# VURO v1.1–v1.2 Canonical Language Specification Addendum

> **Status**: Wave 4 Platform Contract (`PLT-011`) — Strictly Backward-Compatible Extension of [vuro_spec_v1.md](vuro_spec_v1.md)
> **Implementation**: `platform/vuro_v12/` (`vuro-v12` parser, type/effect/MVS/reactive checker, `VuroHIR v1.2` optimizer, Lean 4 TV witness emitter)
> **Diagnostics Contract**: Conforms strictly to [diagnostics_schema.json](diagnostics_schema.json) (`vuro-diagnostics/v1`)

---

## 1. Backward Compatibility & Scope {#scope}

Every valid VURO v1.0 translation unit (`module`, `import`, `struct`, `fn`, `Table<T>` pipelines, `Pool<T>`/`Handle<T>`, `Slice<T>`, `Option<T>`, `Arena`, `effect(pure|io|async)`, `pre`/`post`) compiles unchanged under VURO v1.1–v1.2. VURO v1.1–v1.2 adds zero-GC systems primitives, declarative host/web/edge/accelerator boundaries, static reactive CSR graphs, overflow-free bounds contracts, and unified 30-bit Perceus sticky reuse without introducing implicit coercions, lifetimes (`'a`), or tracing GC.

---

## 2. 12-Width Scalar Type System & Total Numerics {#scalars}

VURO v1.1 aligns 1:1 with native SIMD lanes, WebGPU `f16`, and all 12 ECMA-262 / WebIDL `TypedArray` widths:

| Type | Bytes | Align | Shift (`log2`) | Semantics & Suffix |
| :--- | :---: | :---: | :---: | :--- |
| `u8` / `i8` | 1 | 1 | 0 | Unsigned / two's-complement 8-bit integer (`42u8`, `-1i8`) |
| `u8_clamped` | 1 | 1 | 0 | Clamped `[0, 255]` pixel/channel scalar (`255u8_clamped`, IEEE ties-to-even clamp) |
| `u16` / `i16` | 2 | 2 | 1 | Unsigned / two's-complement 16-bit integer (`100u16`, `-5i16`) |
| `u32` / `i32` | 4 | 4 | 2 | Unsigned / two's-complement 32-bit integer (`0u32`, `1i32`) |
| `u64` / `i64` | 8 | 8 | 3 | Unsigned / two's-complement 64-bit integer (`0u64`, `1i64`) |
| `f16` | 2 | 2 | 1 | IEEE-754 binary16 half-precision float (`1.5f16`, round-to-nearest-even) |
| `f32` / `f64` | 4 / 8 | 4 / 8 | 2 / 3 | IEEE-754 binary32 / binary64 float (`0.5f32`, `1.0f64`) |

### 2.1 Zero Implicit Coercion Rule (`VURO3101`)
- No implicit widening, narrowing, sign conversion, or float/integer coercion exists across any pair of the 12 scalar types (`u8` never silently widens to `u16`/`u32`; `f32` never silently widens to `f64`; `u8` and `u8_clamped` are distinct nominal widths).
- Untyped integer/float literals resolve strictly from their immediate typed binding or binary-operator context; suffixed literals carry an exact concrete width.

### 2.2 Explicit Total Ops, Zero-`errno` Pure Math & Default `no_fma`
All potentially UB numeric operations are exposed exclusively as total, deterministic intrinsics:
- **Explicit Total Conversions**: `to_i32_wrap(x)` (ECMA-262 `ToInt32`), `to_u32_wrap(x)` (`ToUint32`), `to_u8_clamp(x)` (`ToUint8Clamp` -> `u8_clamped`), plus explicit width casts `to_u8`, `to_i8`, `to_u16`, `to_i16`, `to_u32`, `to_i32`, `to_u64`, `to_i64`, `to_f16`, `to_f32`, `to_f64`, `to_u8_clamped`.
- **Total Checked Division & Masked Shifts**: `div_checked(a, b) -> Result<T, i32>` and `rem_checked(a, b) -> Result<T, i32>` reject divisor `0` and signed `MIN / -1` without hardware traps; `shl_masked(a, b)` and `shr_masked(a, b)` mask shift counts modulo bit-width (`& (W - 1)`).
- **Zero-`errno` Pure Math & Default `no_fma`**: All floating-point operations default to strict IEEE-754 non-contracted (`no_fma`) semantics and zero-`errno` pure math (`sqrt_pure`, `abs_pure`, `min_pure`, `max_pure`) to guarantee bit-exact parity across ARM64, x86_64 AVX-512, Wasm32, and GPU backends. Associative float reassociation requires explicit `@fast_math(reassoc)`.

---

## 3. Zero-Alloc `Result<T, E>`, `?` Propagation & Uncatchable `!Terminate` {#result}

- **`Result<T, E>`**: Stack-allocated tagged union (`ok(v)` | `err(e)`) with zero heap allocation and deterministic C-ABI layout `{ tag: u8, payload: union(T, E) }`.
- **Exhaustive Matching**:
  ```vuro
  match res {
      ok(v) -> { ... },
      err(e) -> { ... },
  }
  ```
- **Structured `?` Propagation (`VURO5102`)**: Postfix `expr?` evaluates `expr: Result<T, E>`, yielding `T` on `ok(v)` or immediately returning `err(e)`. Valid ONLY inside functions returning `Result<_, E>` with an identical error type `E`.
- **Uncatchable Ambient `!Terminate` Effect (`VURO5102`)**: Sandbox termination / watchdog preemption (`!Terminate`) is an ambient non-swallowable control effect. Neither `match` nor `?` may intercept, catch, or suppress `!Terminate`; termination propagates unconditionally to the host runtime boundary.
- **Effect-Driven Safepoint Elimination**: Functions marked `effect(pure)` (or `effect(pure, noalloc)`) containing only bounded counted `for i in a..b` or fused `Table<T>` loops elide inner-loop `StackGuard` and Wasm `memory.grow` epoch polls.

---

## 4. `SharedSlice<T>` & Lexical `lease(buf) |view| { ... }` {#memory}

### 4.1 Atomic-Only `SharedSlice<T>` (`VURO4101`)
`SharedSlice<T>` models shared cross-thread / `SharedArrayBuffer` backing stores where non-atomic mutable aliasing is undefined behavior:
- **Permitted Operations ONLY**:
  - `s.atomic_load(idx)` / `s.atomic_load(idx, order)` -> `T`
  - `s.atomic_store(idx, val)` / `s.atomic_store(idx, val, order)` -> `void`
  - `s.cas(idx, expected, desired)` / `s.cas(idx, expected, desired, order)` -> `bool`
  - `s.futex_wait(idx, expected, timeout_ns)` -> `i32`
  - `s.futex_wake(idx, count)` -> `i32`
  - `s.len()` -> `u64`
- **Static Rejection (`VURO4101`)**: Non-atomic element indexing (`s[i]`, `s[i] = v`), declaring `inout SharedSlice<T>`, passing `inout s`, or leasing `lease(s)` is a compile-time error.

### 4.2 Lexical External Buffer Borrow `lease(buf) |view| { ... }` (`VURO4102`)
```vuro
lease(raw_buf) |view| {
    let sub: Result<Slice<u8>, i32> = view.subslice(off, n);
    ...
}
```
- Acquires a scoped lexical borrow `view: Slice<T>` from `buf: Buffer<T>` (or `Slice<T>`), pinned for the exact lexical block `{ ... }`.
- **Static Rejection (`VURO4102`)**: Inside the lease body, invoking `.detach()`, `.resize(...)`, `.grow(...)`, `.memory_grow(...)`, calling `memory.grow(...)`, reassigning `buf`, or passing `inout buf` is rejected at compile time, preventing dangling pointers after host detach or Wasm linear memory relocation.

### 4.3 Overflow-Free Subtraction/Shift Bounds Contract
Every slice/subslice/lease bounds check lowers in `VuroHIR v1.2` to `BoundsCheckShift`:
```text
off <= len && n <= ((len - off) >> elem_shift)
```
where `elem_shift = log2(sizeof(T))` (`0, 1, 2, 3`). Because subtraction precedes right-shift after confirming `off <= len`, integer wraparound on `off + n * sizeof(T)` is mathematically impossible.

---

## 5. Declarative Boundary Syntax & First-Class Attributes {#boundaries}

### 5.1 Declarative Extern Imports
```vuro
extern host fn host_emit_metric(code: u32, val: f64) -> void effect(io);
extern webidl "web/canvas2d.webidl" as canvas2d;
extern wit "wasi/edge-metrics.wit" as edge_wit;
```
- `extern host fn` declares a typed C-ABI host callback with an explicit `effect(...)` contract enforced by the caller's effect lattice.
- `extern webidl` and `extern wit` bind external host interface descriptors under a module-local namespace alias; calls through `webidl`/`wit` namespaces require at least `effect(io)` (`VURO5101` inside `effect(pure)`).

### 5.2 First-Class Function Attributes
| Attribute | Semantics & Compile-Time Invariants |
| :--- | :--- |
| `@export(napi)` / `@export(napi, batch)` | Exports a Node/Bun N-API entrypoint (optional batched dispatch) and generates an automatic `O(k^2)` runtime `noalias` slice-disjointness plan across all mutable slice/table/buffer parameters. |
| `@export(web)` | Exports a Wasm32 web module entrypoint with zero-GC ABI metadata and `memory.grow` epoch safety. |
| `@export(faas)` | Exports a multi-tenant Edge FaaS handler entrypoint with `!Terminate` propagation and quota/sandbox hooks. |
| `@shader(workgroup = N)` | Marks a unified compute kernel for heterogeneous lowering (WGSL / SPIR-V / PTX). MUST be `effect(pure)` and `N` MUST be a power of 2 in `1..=1024` (`VURO5101`). |
| `@max_depth(N)` | Declares a static recursion / nesting depth cap `N >= 1` checked at compile time and emitted in export metadata. |
| `@fast_math(reassoc)` | Opts a function's floating-point reductions into associative reordering for parallel SIMD/GPU execution. |

---

## 6. Declarative Reactive Primitives (`signal` / `derived`) {#reactive}

```vuro
signal viewport_w: u32 = 1920u32;
signal viewport_h: u32 = 1080u32;
derived pixel_count: u64 = to_u64(viewport_w) * to_u64(viewport_h);
```
- **Static Acyclicity (`VURO6101`)**: `signal` nodes are reactive roots; `derived` nodes depend purely on `signal` and earlier/other `derived` nodes. Any cycle (`A -> B -> A` or self-reference `A -> A`) is statically rejected with `VURO6101` and a concrete cycle trace counterexample.
- **Effect Isolation (`VURO5101`)**: Mutating a `signal` (`viewport_w = 1280u32;` or `viewport_w.set(1280u32);`) is forbidden inside `effect(pure)` functions; directly assigning to a `derived` node is always rejected (`VURO4002`).
- **Static Topological CSR Lowering**: `VuroHIR v1.2` Pass 4 lowers all `signal` and `derived` nodes into a flat topological order, Compressed Sparse Row (`csr_row_offsets`, `csr_col_targets`) forward-edge arrays, and `u64` dirty-bitset propagation words — zero GC, zero VDOM, zero `'a` lifetimes.

---

## 7. Unified 30-Bit Perceus Sticky Guard Band {#perceus}

`VuroHIR v1.2` Pass 3 models Perceus Functional-But-In-Place (FBIP) reference counts in signed `i32` with a unified 30-bit sticky guard band:
- `RC_STICKY = -0x4000_0000` (`-1_073_741_824`): any object with `rc <= RC_STICKY` is permanently immortal/sticky (single signed comparison protects against concurrent underflow across up to `2^30` simultaneous atomic decrements).
- `rc == 0`: unique thread-local owner (`DropReuseLocal` reuses storage in place with zero atomic RMW).
- `rc > 0`: thread-local shared (`rc + 1` local references; saturates to `RC_STICKY` on `i32::MAX`).
- `RC_STICKY < rc < 0`: thread-shared atomic (`-rc` atomic references; irreversible promotion via `PromoteAtomic`; `DropReuseAtomic` triggers ONLY on `rc == -1` paired with an `Acquire` fence).

---

## 8. VURO v1.1–v1.2 Diagnostic Code Registry {#diagnostics}

| Code | Category | Trigger & Required Witness |
| :--- | :--- | :--- |
| `VURO3101` | Scalar Widths | Implicit coercion between distinct widths among the 12 scalars (`u8..f64`, `u8_clamped`). |
| `VURO4101` | Shared Memory | Non-atomic indexing, `inout` aliasing, or `lease` on `SharedSlice<T>`. |
| `VURO4102` | Buffer Lease | `detach`/`resize`/`grow`/`memory.grow` or mutable alias of `buf` inside `lease(buf) \|view\| { ... }`. |
| `VURO5101` | Pure / Shader | `effect(pure)` calling `io`/`async`, mutating `signal`/global, or `@shader` violating purity or power-of-2 `workgroup in 1..=1024`. |
| `VURO5102` | Result / Terminate | `?` outside `Result<_, E>`, mismatched `E`, or attempting to catch/match `!Terminate`. |
| `VURO6101` | Reactive DAG | Cyclic dependency among `signal`/`derived` declarations (includes cycle trace counterexample). |

---

## 9. `VuroHIR v1.2` Passes & Lean 4 Translation Validation Witnesses {#hir_tv}

`VuroHIR v1.2` runs five deterministic optimization/lowering passes:
1. **Pass 1 — Auto-SoA & Overflow-Free Bounds**: 64-byte aligned columnar layouts (`SOA_COL_ALIGN = 64`) + `BoundsCheckShift` (`off <= len && n <= (len - off) >> shift`).
2. **Pass 2 — Deforestation Pipeline Fusion**: Fuses `Table<T>` `.where/.update` and `.where/.map/.sum/.count` chains into single-pass `FusedTableLoop` ops with zero intermediate allocations.
3. **Pass 3 — Perceus 30-Bit Sticky FBIP Reuse**: Inserts explicit `DupLocal`/`DropLocal`/`DropReuseLocal` vs `PromoteAtomic`/`DupAtomic`/`DropAtomic`/`DropReuseAtomic` guarded by `RC_STICKY = -0x4000_0000`.
4. **Pass 4 — Static Reactive CSR Lowering**: Compiles acyclic `signal`/`derived` declarations into topological CSR adjacency tables + `u64` dirty-bitsets.
5. **Pass 5 — Export, Shader & Extern Metadata**: Emits `ExportSpec` (with `O(k^2)` `noalias` pairs), `ShaderKernelSpec`, `ExternDeclHir`, and safepoint-elision flags.

Passes 1–3 emit deterministic `HirPassWitness` JSON objects (`schema_version: 1`, `pass_kind: "deforestation" | "auto_soa" | "perceus_30bit"`) for external Translation Validation (`VuroHirTV.hir_passes_sound`).

---

## 10. Canonical v1.1–v1.2 Grammar Addendum (EBNF) {#grammar}

```ebnf
top_decl        = struct_decl | extern_decl | reactive_decl | fn_decl_v12 ;

extern_decl     = "extern" , "host" , "fn" , IDENT , "(" , [ param_list ] , ")"
                , "->" , type_expr , effect_clause_v12 , ";"
                | "extern" , ( "webidl" | "wit" ) , STR_LIT , "as" , IDENT , ";" ;

reactive_decl   = ( "signal" | "derived" ) , IDENT , ":" , type_expr , "=" , expr , ";" ;

fn_decl_v12     = { fn_attr } , "fn" , IDENT , "(" , [ param_list ] , ")"
                , "->" , type_expr , effect_clause_v12
                , { pre_clause } , { post_clause } , block ;

fn_attr         = "@" , "export" , "(" , ( "napi" , [ "," , "batch" ] | "web" | "faas" ) , ")"
                | "@" , "shader" , "(" , "workgroup" , "=" , INT_LIT , ")"
                | "@" , "max_depth" , "(" , INT_LIT , ")"
                | "@" , "fast_math" , "(" , "reassoc" , ")" ;

effect_clause_v12 = "effect" , "(" , effect_kind , [ "," , "noalloc" ] , ")" ;

prim_type_v12   = "u8" | "i8" | "u16" | "i16" | "u32" | "i32" | "u64" | "i64"
                | "f16" | "f32" | "f64" | "u8_clamped" | "bool" | "str" | "void" ;

container_v12   = container_type
                | "SharedSlice" , "<" , type_expr , ">"
                | "Buffer"      , "<" , type_expr , ">"
                | "Result"      , "<" , type_expr , "," , type_expr , ">" ;

lease_stmt      = "lease" , "(" , expr , ")" , "|" , IDENT , "|" , block ;

result_match    = "match" , cond_expr , "{"
                , "ok"  , "(" , IDENT , ")" , "->" , block , ","
                , "err" , "(" , IDENT , ")" , "->" , block , [ "," ] , "}" ;

try_postfix     = postfix_expr , "?" ;
```

