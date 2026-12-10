# `src/diagnostics/perf-jit.h` — Learn Note (`depth=why`)

- **Upstream**: `https://github.com/v8/v8` @ `b280bda3e54ee506b401232b0e874aa23267fe8c` (`146` LOC; companion implementation `src/diagnostics/perf-jit.cc`, `566` LOC)
- **Governs VURO**: `M-004`, `PLT-001` (`perf 7.0.14` harness on `sansha-249`), `PLT-007` (AOT DWARF/unwind emission), `MIG-003` (cross-OS ELF/Mach-O/PE), `MIG-004` (Wasm source maps)

## What

`PerfJitLogger` (`src/diagnostics/perf-jit.h:42-139`) is V8's Linux `perf` and macOS `samply` JIT-symbolization logger, compiled only on `V8_OS_LINUX || V8_OS_DARWIN` (`:33-34`). Subclassing `CodeEventLogger`, it streams binary `jitdump` (`jit-<pid>.dump`, magic `0x4A695444`) records whenever V8 installs compiled JavaScript (`Tagged<AbstractCode>`) or WebAssembly (`const wasm::WasmCode*`) machine code—emitting symbol names, raw instruction bytes (`JIT_CODE_LOAD`), source-position debug info (`JIT_CODE_DEBUG_INFO`), and `.eh_frame` DWARF unwind tables (`JIT_CODE_UNWINDING_INFO`) so post-processing (`perf inject --jit` or `samply`) can synthesize ELF objects for profiling and stack unwinding.

- **State & ABI constants**: Per-process ref-counted singleton static fields (`perf_output_handle_`, `reference_count_`, `marker_address_`, `code_index_`, `process_id_`, `:132-139`), a 2 MiB stdio write buffer (`kLogBufferSize = 2 * MB`, `:75`), ELF `e_machine` target mapping (`GetElfMach()` across 9 ISAs, `:89-122`), and pointer-width ELF header adjustment (`kElfHeaderSize = 0x34` / `0x40`, `:124-130`).
- **Risks & limits**: `CodeMoveEvent` hits `UNREACHABLE()` (`:47-50`), interpreted bytecodes are ignored (`BytecodeMoveEvent` no-op, `:51-52`), and `JS_TO_WASM_FUNCTION`/`WASM_TO_JS_FUNCTION` wrappers skip debug info (`perf-jit.cc:247-254`), creating profiler blind spots across dynamic/interop boundaries.

## How

- Restrict `PerfJitLogger` compilation to `V8_OS_LINUX || V8_OS_DARWIN`, inherit from `CodeEventLogger`, hard-fail on `CodeMoveEvent` via `UNREACHABLE()` (relocating code objects is unsupported), and no-op `BytecodeMoveEvent` and `CodeDisableOptEvent` — evidence: `src/diagnostics/perf-jit.h:33-54`
- Manage a single process-wide `jit-<pid>.dump` stream via ref-counted static globals (`perf_output_handle_`, `reference_count_`, `marker_address_`, `code_index_`, `process_id_`) serialized under `GetFileMutex()` and backed by a 2 MiB `_IOFBF` stdio buffer (`kLogBufferSize = 2 * MB`) to reduce write syscall overhead during JIT bursts — evidence: `src/diagnostics/perf-jit.h:70-75,132-139` and `src/diagnostics/perf-jit.cc:62-65,124-139,180-218`
- Advertise the dump file to Linux `perf` in `OpenJitDumpFile()` by `mmap`ping one page with `PROT_READ | PROT_EXEC` (`marker_address_`) so `perf record` captures a kernel `MMAP` record (unmapped in `CloseJitDumpFile()`), while omitting `mmap` on Darwin because `samply` interposes `open()` directly, and optionally unlinking the file right after `open()` under `--perf-prof-delete-file` — evidence: `src/diagnostics/perf-jit.h:57-58,136` and `src/diagnostics/perf-jit.cc:141-196`
- Emit `jitdump` records in strict `perf inject` order across both JS (`AbstractCode`) and Wasm (`wasm::WasmCode*`) `LogRecordedBuffer` overloads: `LogWriteDebugInfo` first, then `LogWriteUnwindingInfo` (`.eh_frame` or empty eh_frame fallback), then `WriteJitCodeLoadEntry` (copying code bytes + monotonic `code_index_`), offsetting debug PCs by `+ kElfHeaderSize` (`0x34` 32-bit, `0x40` 64-bit) to account for the synthetic ELF header prepended by `perf inject` — evidence: `src/diagnostics/perf-jit.h:61-67,77-88,124-130` and `src/diagnostics/perf-jit.cc:244-302,415-421,485-491,504-537`
- Map V8 target architectures to ELF `e_machine` constants in `GetElfMach()` (`IA32=3`, `X64=62`, `ARM=40`, `MIPS64=8`, `LOONG64=258`, `ARM64=183`, `S390x=22`, `PPC64=21`, `RISCV=243`) for `PerfJitHeader::elf_mach_target_` and timestamp events via monotonic `GetTimestamp()` (`TimeTicks::Now().InNanoseconds()`) — evidence: `src/diagnostics/perf-jit.h:60,89-122` and `src/diagnostics/perf-jit.cc:220-222,545-561`

## Why

### Process-Wide Ref-Counted Singleton `jit-<pid>.dump` with Linux `PROT_EXEC` Marker `mmap`
- driver: Compatibility with Linux `perf inject --jit` discovery protocol and multi-isolate V8 processes sharing a single OS PID.
- alternatives: Creating one `jitdump` file per `Isolate` without `PROT_EXEC` `mmap` — worse: `perf` keys `jit-<pid>.dump` by process ID and ignores non-executable `MMAP` records when locating JIT dump files, so per-isolate files collide or go undiscovered; conversely, executing `mmap` on macOS adds latency unnecessary for `samply`'s `open()` interposition.
- tradeoff: Serializes all isolates' code-emission logging behind one global `LazyRecursiveMutex`, leaves a live `PROT_EXEC` page mapping for the dump file on Linux, and couples cleanup to exact `reference_count_` balance.
- significance: Highlights the OS-specific plumbing required purely to make JIT-generated code visible to hardware profilers—plumbing VURO's AOT pipeline avoids entirely when binaries carry standard ELF/Mach-O symbol and DWARF sections.
- level: V (`src/diagnostics/perf-jit.h:132-139`, `src/diagnostics/perf-jit.cc:156-218`)

### Strict Pre-Load Ordering of Debug Info, `.eh_frame` Unwinding, and `+kElfHeaderSize` PC Offset
- driver: `perf inject --jit` protocol requirement that debug/unwinding records precede their associated `JIT_CODE_LOAD` record and address instructions relative to the synthesized per-function ELF image.
- alternatives: Emitting only `JIT_CODE_LOAD` symbol names (like `--perf-basic-prof`), or omitting `+ kElfHeaderSize` — worse: without `.eh_frame` unwinding info, DWARF call-graph profiling (`perf record --call-graph dwarf`) breaks across JIT frames; without `+ kElfHeaderSize`, `perf annotate` misaligns every source line by `0x34`/`0x40` bytes.
- tradeoff: Copies every JIT function's machine code and source-position table out-of-band to disk under a global lock, adding memory/I/O overhead during tier-up, and still skips debug info on `JS_TO_WASM_FUNCTION`/`WASM_TO_JS_FUNCTION` wrappers (`perf-jit.cc:247-254`).
- significance: Demonstrates that symbol names alone are insufficient for microarchitectural attribution (`instruments.tsv` `perf` + `llvm-mca`); accurate source-line and stack-unwind records are essential for diagnosing hot loops and FFI crossings.
- level: V (`src/diagnostics/perf-jit.h:77-88,124-130`, `src/diagnostics/perf-jit.cc:244-265,415-421,504-537`)

### Disallowing `CodeMoveEvent` (`UNREACHABLE`) and Custom 2 MiB Buffered I/O
- driver: Eliminating write-syscall distortion during profiling while matching V8's non-moving `InstructionStream` / Wasm code-space model when `--perf-prof` is active.
- alternatives: Supporting `PerfJitBase::kMove` events dynamically or using libc's default 4–8 KiB `stdio` buffer — worse: tracking moved code objects complicates `jitdump` timestamp ordering against sampled PCs, and small buffers cause frequent `write()` syscalls that pollute profiled CPU cycles.
- tradeoff: Any GC/compaction configuration that moves `InstructionStream` while `PerfJitLogger` is attached immediately crashes at `UNREACHABLE()`, and a sudden crash before `CloseJitDumpFile()` can leave up to 2 MiB of buffered records unflushed.
- significance: Reinforces why AOT binaries with immutable `.text` segments (`MIG-003`) provide strictly superior, zero-runtime-overhead `perf` fidelity compared to JIT engines.
- level: V (`src/diagnostics/perf-jit.h:47-50,73-75`, `src/diagnostics/perf-jit.cc:183`)

## VURO Gap & Lean 4 Obligations

1. **AOT DWARF Line Tables & Unwind Emission (`PLT-001`, `PLT-007`, `MIG-003`)**: Pure AOT (`DECIDE dyn_lane=none`) deletes V8's `jitdump` writer, `PROT_EXEC` marker `mmap`, and `CodeMoveEvent` hazards, **but** VURO only realizes this observability advantage if `platform/mlir_backend/` (`PLT-007`) preserves `VuroHIR` source spans into MLIR `loc(...)` attributes and compiles release binaries with DWARF line tables (`-gline-tables-only` / split DWARF) plus `.eh_frame` / frame pointers so `perf 7.0.14` on `sansha-249` (`instruments.tsv`) annotates fused/SIMD loops directly to `.vuro` lines.
2. **Wasm `name` Section & Source-Map Emission for Live V8 Profiling (`MIG-004`)**: V8's `PerfJitLogger::LogWriteDebugInfo(const wasm::WasmCode*)` (`perf-jit.cc:432-501`) only emits source-line attribution when a `.wasm` binary carries non-anonymous function names and a valid `WasmModuleSourceMap` (`sourceMappingURL`). `vuro-web` (`MIG-004`) must emit deterministic Wasm `name` custom sections and optional `.wasm.map` files so VURO kernels running inside V8 `perf` / Chrome DevTools never collapse into anonymous stubs.
3. **Canonical Demangled Symbol & FFI-Wrapper Attribution (`PLT-007`, `CIO-005`)**: Unlike V8's `JS_TO_WASM`/`WASM_TO_JS` debug-info gap (`perf-jit.cc:247-254`), VURO's C-ABI/N-API (`CIO-005`) and `.wasm` wrappers should emit stable, human-readable symbol prefixes (`vuro::<mod>::<fn>`, `vuro_napi::<fn>`, `vuro_wasm::<fn>`) so profiler flamegraphs separate kernel time from host-bridge marshaling overhead.
4. **Formal / Mechanical Verification Obligations (`PLT-007`, `PLT-008`, `PLT-010`)**:
   - `hir_span_provenance_preserved`: Structural invariant (modelled in `VuroCoreSem` / `VuroHIR` verifier) that every `VuroHIR` rewrite pass (fusion, SoA transform, loop peeling, Perceus reuse) propagates a valid `SpanId ≠ 0` to every synthesized op, preventing `<unknown>:0` regressions.
   - `artifact_symbol_and_unwind_gate`: Automated check in `PLT-007`/`MIG-003`/`MIG-004` gates verifying non-empty `.symtab` + `.eh_frame` (native ELF/Mach-O) and valid `name` custom section (`.wasm`) covering 100% of exported VURO functions.
