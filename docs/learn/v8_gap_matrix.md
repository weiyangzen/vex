# VURO vs V8 — 1:1 Source-Audited Gap Matrix & Lean 4 Coverage Obligations (`M-004`)

> Synthesized from 20 `depth=why` 1:1 learning notes under `docs/learn/files/v8_deep/` covering 16 core files of pinned `v8/v8@b280bda3e54ee506b401232b0e874aa23267fe8c` (600+ verified `path:line` citations, 0 errors).

## 1. Audited 1:1 V8 Source Coverage (16 Files + 4 Folder Decompositions)

| Slice | V8 Core Files Audited (`@b280bda3`) | 1:1 Notes Path |
| :--- | :--- | :--- |
| **1. API & Embedding** | `include/v8-isolate.h`, `include/v8-array-buffer.h`, `include/v8-typed-array.h`, `src/api/api.cc` | `docs/learn/files/v8_deep/{include,src/api}/` |
| **2. Sandbox & Quotas** | `src/sandbox/sandbox.h`, `src/sandbox/external-pointer-table.h`, `src/execution/stack-guard.h`, `src/heap/heap-allocator.h` | `docs/learn/files/v8_deep/src/{sandbox,execution,heap}/` |
| **3. Numerics, JSON, Futex, Hash** | `src/numbers/conversions.h`, `src/json/json-parser.h`, `src/execution/futex-emulation.h`, `src/strings/string-hasher.h` | `docs/learn/files/v8_deep/src/{numbers,json,execution,strings}/` |
| **4. Turboshaft, Wasm, Perf** | `src/compiler/turboshaft/machine-optimization-reducer.h`, `src/compiler/turboshaft/loop-peeling-reducer.h`, `src/wasm/wasm-objects.h`, `src/diagnostics/perf-jit.h` | `docs/learn/files/v8_deep/src/{compiler/turboshaft,wasm,diagnostics}/` |

---

## 2. High-ROI Gaps to Close Now (`GAP-CLOSE-NOW` + `GAP-LEAN4-OBLIGATION`)

| Gap ID | V8 Evidence (`path:line`) | Concrete VURO Deficit Found | Target Item | Lean 4 Model & Obligation (`PLT-008` / `PLT-010`) |
| :--- | :--- | :--- | :---: | :--- |
| **G01** | `src/sandbox/sandbox.h` vs `platform/pal/src/vmem.rs:21-28` | Inline `AllocHeader` at `user_addr - 64` can be forged by tenant underflow; lacks `PROT_NONE` guard cage & non-exec ceiling | `PLT-009` | `SandboxLease`: out-of-band metadata isolation + guard page disjointness |
| **G02** | `src/sandbox/external-pointer-table.h` vs `platform/runtime_mem/src/pool.rs:48-54,235-316` | `VuroHandle` / `RawPool` lacks runtime `type_tag` (`TagRange`) & out-of-band host `Zap` revocation; prior `HandleSafety.lean` used unbounded `Nat` instead of finite `u32` `RETIRED_GEN` | `PLT-008`, `PLT-009` | `PoolU32Model`: 4-state finite `u32` slot (`Free/Live/Zapped/Retired`) + `TagRange` + wraparound ABA immunity |
| **G03** | `src/execution/stack-guard.h` vs `platform/hir/`, `platform/mlir_backend/` | Zero cooperative interrupt/watchdog poll in loops or stack redzone guard; infinite loops hang worker threads | `PLT-008`, `PLT-009` | `SandboxLease`: lock-free CAS `activeLimit ∈ {realLimit, kInterruptLimit}` + `InterruptLevel` lattice composing with `Effect` |
| **G04** | `src/heap/heap-allocator.h`, `src/api/api.cc:250-331` vs `platform/runtime_mem/src/arena.rs:86,142` | `Arena`/`Pool` `.expect()`/`assert!` crash host on OOM; no per-sandbox soft/hard quota, bounded reclaim retry, or seeded OOM fault injection | `PLT-008`, `PLT-009` | `SandboxLease`: `usedBytes <= hardLimit`, bounded retry termination, atomic rollback on `QuotaExceeded` |
| **G05** | `include/v8-array-buffer.h:161-232`, `src/api/api.cc:4385-4426,9162-9544`, `src/wasm/wasm-objects.cc:1018-1083` | Missing `ExternalBufferLease` guarding `EmptyBackingStore` after detach, `ResizableArrayBuffer` / `WasmMemory.grow` OOB shrink, `SharedArrayBuffer` atomic-only access (no Rust `&mut [T]`!), small on-heap TypedArrays (`<= 64B`), and `len == 0` immediate disposal | `PLT-008`, `PLT-009`, `CIO-005`, `MIG-004` | `SandboxLease`: `BufferState` (`Attached/Pinned/Detached/OutOfBounds/Shared/Immutable`), `Detach`/`Resize`/`WasmGrow` require `active_leases == 0` |
| **G06** | `src/api/api.cc:3028-3066,10404-10468` | Missing non-swallowable nested termination propagation (`MustPropagateTerminationException`) & 3-bit RAII `DisallowReentryScope` | `PLT-008`, `PLT-009`, `CIO-005` | `SandboxLease`: `PopTryFrame`/`Reset` never clears `terminating` while nested or `call_depth > 0` |
| **G07** | `include/v8-typed-array.h:27-365` | Need unconditional release-mode 12-width TypedArray validation (`u8/u8_clamped/i8/u16/i16/u32/i32/f16/f32/f64/i64/u64`), alignment `byte_offset % w == 0`, overflow-safe `u64` bounds, `f16` & `ToUint8Clamp` | `PLT-008`, `PLT-009`, `CIO-005` | `VuroCoreSem`: finite 64-bit `byte_offset + length * w <= buf_len` no-wrap proof + `ToUint8Clamp` |
| **G08** | `src/numbers/conversions.h`, `src/compiler/turboshaft/machine-optimization-reducer.h` vs `platform/mlir_backend/src/types.rs:206-220` | Float bitwise ops fall through; raw `arith.fptosi` UB on `NaN`/`±Inf`/overflow; missing total `DoubleToInt32` (mod `2^32`), `-0.0` preservation (`x + +0.0` != `x`), NaN non-reflexivity, `INT_MIN / -1` trap, shift count masking `y & (w - 1)` | `PLT-008`, `PLT-009`, `PLT-010` | `VuroCoreSem`: signed-zero/NaN identities, total `DoubleToInt32`, `INT_MIN / -1`, shift masking |
| **G09** | `src/json/json-parser.h` vs `targets/cpu_io/codecs/src/json_schema.rs:58-186` | `skip_json_value` unbounded recursion DoS; `parse_json_str` blind `p += 2` allows illegal escapes, raw `< 0x20` control chars, lone UTF-16 surrogates `\uD800..\uDFFF`, invalid UTF-8; `parse_u64_inline` unchecked overflow & leading zeros (`007`) | `PLT-009`, `PLT-010` | `JsonSecurityModel` (in `VuroCoreSem`): iterative depth cap, strict RFC 8259 escape/surrogate/UTF-8, exact `EOS` |
| **G10** | `src/execution/futex-emulation.h` vs `platform/pal/src/sync.rs:129-329` | WASI/fallback bucket `Condvar::notify_one` can starve colliding addresses (lost wakeup); Linux `FUTEX_WAIT_PRIVATE` relative timeout lacks `EINTR` deadline recompute; missing exact-count `wake(n)` | `PLT-009`, `PLT-010` | `IoReactorModel` / `FutexQueue`: no-lost-wakeup, exact wake count, monotonic deadline |
| **G11** | `src/strings/string-hasher.h` vs `platform/frontend/src/intern.rs:90-106` | Unseeded fixed FNV-1a vulnerable to O(N^2) hash-flooding DoS; missing non-zero sentinel (`kZeroHash = 27`) | `PLT-009` | `StringHasher` property checks: seeded mixing + deterministic `--hash-seed` override + non-zero sentinel |
| **G12** | `src/compiler/turboshaft/loop-peeling-reducer.h` + `C-KOKA` `Perceus` | Need finite signed `i32` Perceus RC state machine (`0` unique / `>0` local / `<0` atomic / `i32::MIN` sticky + `drop_reuse`) + peeled-loop SSA dominance & cycle watchdog check | `PLT-008`, `PLT-010` | `PerceusI32Model`: exhaustive 30-cell `rc_class × op` transition matrix + 0-leak/0-UAF invariants |
| **G13** | `src/wasm/wasm-objects.h`, `src/diagnostics/perf-jit.h` | `vuro-web` needs Wasm `memory.grow` detach epoch guard, 64 KiB page-limit checks, WebIDL/WIT instant API codegen + reactive `Signal`/`Handle<Node>` web layer, plus Wasm `name` section & DWARF/`.eh_frame` symbolization | `MIG-004`, `CIO-005` | `SandboxLease`: `wasm_page_grow_no_overflow`, `wasm_slice_bounds_u64_safe`; symbol coverage gate |

---

## 3. Explicitly Delegated Low-ROI Surfaces (`GAP-DELEGATE-HOST`)

Per `DECIDE wave3_roi_scope` & `DECIDE pluggability_strategy`, these V8/Chromium surfaces are intentionally delegated to existing Chrome / Node.js / Bun hosts rather than re-implemented:
- HTML5 / CSS / Blink DOM / HarfBuzz / Skia 2D / QUIC / WebRTC / Media DRM (15M+ LOC browser shell)
- Unstable C++ `v8.h` internal ABI (`v8::IsolateGroup`, `v8::SnapshotCreator`, `v8::CppHeap` Oilpan, `UseCounterFeature`, `ShadowRealm`, `ETW`/`JitCodeEventHandler`)
- Legacy 1995 ECMA-262 dynamic runtime features (`eval`, `with`, `Proxy`, sparse array holes, `Intl` locale data — absorbed offline via `MIG-001` or delegated to host JS via `CIO-005` / `MIG-004`).
