# `src/wasm/` — Folder Decomposition Learn Note (`depth=why`)

- **Upstream**: `https://github.com/v8/v8` @ `b280bda3e54ee506b401232b0e874aa23267fe8c` (`128` direct entries including `baseline/`, `interpreter/`, `fuzzing/`)
- **Governs VURO**: `M-004`, `CIO-004` (Wasm Component Model FFI), `MIG-004` (`vuro-web` `.wasm`+`.wgsl`+`.mjs`/`.d.ts`), `PLT-008` (`SandboxLease`), `PLT-009`

## What

`src/wasm/` implements V8's complete WebAssembly subsystem—from binary decoding, validation, and canonical type checking through multi-tier compilation (`Liftoff` baseline, `Turboshaft` optimizing frontend, optional `DrumBrake` jitless interpreter), executable code management, sandbox-hardened runtime objects, JS/C-API host bridges, and debugging/fuzzing instrumentation. Rather than treating Wasm as a monolith inside `src/compiler/` or `src/objects/`, the directory is partitioned into six clear vertical modules with explicit include firewalls (`src/wasm/DEPS`):

- **Decode, Validation & Limits**: `decoder.h`, `module-decoder*`, `function-body-decoder*`, `streaming-decoder*`, `wasm-constants.h`, `wasm-limits.h`, `wasm-opcodes*`, `wasm-features*`, `canonical-types*`, `wasm-subtyping*`.
- **Tiered Compilation & Frontends**: `baseline/` (Liftoff), `turboshaft-graph-interface*` (bridge into `src/compiler/turboshaft/`), `function-compiler*`, `module-compiler*`, `pgo*`, `inlining-tree.h`, `interpreter/` (DrumBrake).
- **Code Memory & CFI**: `wasm-code-manager*`, `wasm-code-pointer-table*`, `jump-table-assembler*`, `code-space-access*`, `wasm-serialization*`, `wasm-deopt-data*`.
- **Runtime Objects & Execution**: `wasm-objects*`, `module-instantiate*`, `wasm-engine*`, `stacks*`, `wasm-memory-map-descriptor*`, `wasm-external-refs*`.
- **Host Interop & Wrapper Caches**: `wasm-js*`, `c-api*`, `wasm-wrapper-cache*`, `wasm-export-wrapper-cache*`, `wasm-import-wrapper-cache*`, `wasm-stack-wrapper-cache*`, `well-known-imports*`.
- **Diagnostics & Fuzzing**: `wasm-debug*`, `wasm-disassembler*`, `wasm-module-sourcemap*`, `names-provider*`, `wasm-tracing*`, `wasm-code-coverage.h`, `fuzzing/`.

## How

- Enforce one-way dependency firewalls in `src/wasm/DEPS`: isolate `jump-table-assembler.{h,cc}` from all of `src/` except `src/codegen` and `ubsan.h` (`-src`, `+src/codegen`), block `liftoff-compiler.{h,cc}` from general `src/compiler` internals (`-src/compiler`), and restrict Turboshaft IR headers exclusively to `turboshaft-graph-interface*.{h,cc}` — evidence: `src/wasm/DEPS:1-33,53-62`
- Isolate third-party C-API headers (`third_party/wasm-api/wasm.h`, `wasm.hh`) strictly inside `c-api.{h,cc}` and confine compiler fast-API call coupling to `module-instantiate.cc` and `wasm-engine.h` so core decoder/runtime modules stay embedder-agnostic — evidence: `src/wasm/DEPS:10-16,34-37,63-65`
- Separate normative WebAssembly specification limits from V8 runtime platform caps in `wasm-limits.h` and `wasm-constants.h`: `kWasmPageSize = 0x10000` (64 KiB), `kSpecMaxMemory32Pages = 65'536` (4 GiB), `kSpecMaxMemory64Pages = 262'144` (16 GiB) vs 32-bit host caps (`32'767` pages = 2 GiB - 64 KiB) and dynamic flag-aware `max_mem32_pages()`/`max_mem64_pages()` — evidence: `src/wasm/wasm-constants.h:208-210` and `src/wasm/wasm-limits.h:21-47,86-123`
- Draw a hard sandbox boundary inside `wasm-objects.h` between JS-exposed in-sandbox objects (`WasmModuleObject`, `WasmInstanceObject`, `WasmMemoryObject`, `WasmTableObject`, `WasmGlobalObject`) and out-of-sandbox trusted execution state (`WasmTrustedInstanceData`, `WasmDispatchTable`, `WasmDispatchTableForImports`, `WasmInternalFunction`), bridging them exclusively via `TrustedPointerMember` and 32-bit `WasmCodePointer` indices — evidence: `src/wasm/wasm-objects.h:148-205,579-586,849-880,960-1003,1461-1526`
- Keep execution tiers (`Liftoff`, `Turboshaft`, and `#if V8_ENABLE_DRUMBRAKE` interpreter) interchangeable behind uniform `WasmTrustedInstanceData` (`tiering_budget_array`, `jump_table_start`) and `WasmDispatchTable` layouts, while separating JS<->Wasm boundary conversion (`JSToWasmObject`, `WasmToJSObject`, `UseGenericWasmToJSWrapper`) into dedicated wrapper caches — evidence: `src/wasm/wasm-objects.h:587-590,611-616,631-633,964-1000,1240-1266,2237-2258`

## Why

### Hard `DEPS` Firewalls Between `Liftoff`, `JumpTableAssembler`, `c-api`, and `Turboshaft`
- driver: Preventing cyclic dependencies and compile-time/binary bloat across a 128-file subsystem shared by fast single-pass baseline codegen, top-tier optimizing compilation, and C/JS embedders.
- alternatives: Allowing any file in `src/wasm/` to include `src/compiler/turboshaft/*` and `third_party/wasm-api/*` freely — worse: couples Liftoff's fast streaming compile path to heavy optimizing-compiler headers, leaks C-API embedder types into core module instantiation, and makes `jump-table-assembler` impossible to audit as a minimal low-level codegen primitive.
- tradeoff: Requires explicit adapter files (`turboshaft-graph-interface*`, `c-api*`) and per-file `DEPS` whitelist maintenance whenever a new cross-boundary primitive is added.
- significance: Provides the exact module-hygiene blueprint for VURO's `targets/migrate/web_plug/` (`MIG-004`) and `targets/cpu_io/` (`CIO-004`): isolate binary `.wasm`/`.wgsl` emission from JS host glue (`.mjs`/`.d.ts`) and keep zero sibling-leaf imports.
- level: V (`src/wasm/DEPS:1-66`)

### Separating Declared Spec Limits (`kSpecMax*`) from Runtime Platform Caps (`kV8Max*` / `max_mem*_pages`)
- driver: Conformance with the WebAssembly JS-API specification's module validation rules while protecting 32-bit and memory-constrained hosts from unallocatable reservations.
- alternatives: Using a single hard-coded page cap for both static module validation and runtime `memory.grow` — worse: either rejects valid spec-compliant modules declaring up to 4 GiB/16 GiB maximums on 32-bit hosts, or crashes on OOM when a 32-bit process attempts to allocate `> 2 GiB`.
- tradeoff: Runtime code (`WasmMemoryObject::Grow`, `module-instantiate`) must consistently distinguish declared limits from `max_mem32_pages()`/`max_mem64_pages()` (`wasm-limits.h:37-47`), adding an extra clamping layer.
- significance: Directly constrains VURO's universal `.wasm` bundler (`MIG-004`) and cross-OS WASI release target (`MIG-003`): declared module limits and runtime growth ceilings must be modeled separately and verified for 32-bit browser/mobile hosts.
- level: V (`src/wasm/wasm-limits.h:21-47,86-123`, `src/wasm/wasm-objects.cc:1003-1013`)

### Centralizing Trusted Runtime Metadata and Tiered Interop Wrappers Around `WasmTrustedInstanceData`
- driver: Enforcing V8 Heap Sandbox CFI across direct, indirect, and JS-interop calls while letting functions tier up transparently from Liftoff/generic wrappers to Turboshaft/specialized wrappers.
- alternatives: Embedding raw code pointers and memory bounds inside JS heap objects or compiling bespoke JS<->Wasm wrappers eagerly for every exported function at instantiation time — worse: raw pointers in sandbox memory enable sandbox escapes, and eager wrapper compilation spikes module startup latency (`W1` cold-start tax).
- tradeoff: Increases indirection on first-call export/import dispatch (`wrapper_budget_` tiering) and requires careful lifetime tracking (`WasmDispatchTableData` owning `WasmWrapperHandle`s).
- significance: Explains both why VURO's AOT `.wasm` exports should minimize high-frequency JS<->Wasm scalar crossings (batching via zero-copy `Table<T>` linear-memory slabs in `MIG-004`) and why host-boundary invariants must be formally verified.
- level: V (`src/wasm/wasm-objects.h:577-646,936-1003,1240-1266,1346-1450`)

## VURO Gap & Lean 4 Obligations

1. **Module Firewall for `vuro-web` & Component FFI (`MIG-004`, `CIO-004`)**: Enforce a strict unidirectional DAG inside `targets/migrate/web_plug/` mirroring `src/wasm/DEPS`—separating (a) `.wasm` + `.wgsl` binary/shader emission, (b) linear-memory allocator & page-limit validation, and (c) `.mjs`/`.d.ts` zero-copy host glue—with zero imports from sibling leaves.
2. **Spec-vs-Host Linear-Memory Limit & Detachment Parity (`MIG-004`, `PLT-009`)**: `vuro-web` must encode explicit 64 KiB page `initial`/`maximum` limits compatible with both 64-bit (`<= 65,536` pages) and 32-bit (`<= 32,767` pages) V8 hosts, guard every zero-copy `TypedArray` view against non-shared `memory.grow` detachment, and emit Wasm `name` + source-map sections for live V8 profiling.
3. **Lean 4 Subsystem Contract (`formal/Specs/Models/SandboxLease.lean` in `PLT-008` & `PLT-010`)**:
   - `host_limit_clamp_sound`: Prove `eff_max = min(declared_max, host_cap) ≤ 65536` guarantees every accepted `Grow(delta)` preserves `new_pages * 65536 ≤ min(declared_max, host_cap) * 65536` and never wraps `u32` byte offsets.
   - `bridge_boundary_isolation`: Prove that untrusted JS-side wrapper metadata cannot forge or widen an active `SandboxLease` range `[base, base + len)` beyond the trusted linear-memory extent, verified in lock-step against live V8 execution in `verify/gates/MIG-004.sh` and `PLT-010`.
