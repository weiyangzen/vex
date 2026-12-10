# VURO v1.0 Canonical AI-Native Language Specification

> **Status**: Frozen v1.0 Platform Contract (`PLT-002`)
> **Companion Artifacts**: [grammar.ebnf](grammar.ebnf) · [diagnostics_schema.json](diagnostics_schema.json)
> **Formal Soundness Oracle**: `formal/Proofs/VuroFormal.lean` (`VuroFormal.core_soundness`)

---

## 1. Design Principles

VURO is a statically typed, compiled, zero-GC, AI-native systems and compute language governed by four co-designed invariants:

1. **Canonical Zero-Sugar Syntax**: Exactly one surface representation per language construct. No implicit coercions, no omitted types on bindings, no brace-elided control flow, and no implicit variable shadowing. Minimizing surface entropy maximizes deterministic machine synthesis and compiler throughput.
2. **Mutable Value Semantics (MVS) + Generational Handles**: Structs are C-ABI value types with explicit `inout` mutation and static exclusivity checks (zero tracing GC, zero lifetime annotation syntax). Reference-like graphs use generational `Pool<T>` / `Handle<T>` (`u32 idx + u32 gen`).
3. **Algebraic Effect Lattice**: Every function declares its effect (`pure`, `io`, or `async`) locally in its header. `effect(pure)` guarantees deterministic frame preservation and disjoint commutativity, unlocking lock-free multi-core and accelerator offload lowering.
4. **Data-Oriented Columnar First-Class Pipelines**: `Table<T>` stores records in 64-byte-aligned Struct-of-Arrays (SoA) slabs. Declarative `.where` / `.update` / `.map` / `.sum` / `.count` pipelines fuse via deforestation into tight vectorized loops without intermediate allocations.

---

## 2. Lexical Structure & Source Encoding {#lexical}

- **Encoding**: UTF-8 without BOM. String literals (`str`) are immutable native UTF-8 byte slices.
- **Comments**: Line comments `// ...` and arbitrarily nested block comments `/* ... */`.
- **Identifiers**: `[A-Za-z_][A-Za-z0-9_]*` excluding reserved keywords.
- **Reserved Keywords**:
  `module`, `import`, `struct`, `fn`, `inout`, `effect`, `pure`, `io`, `async`, `pre`, `post`, `let`, `mut`, `if`, `else`, `while`, `for`, `in`, `match`, `some`, `none`, `return`, `true`, `false`, `i32`, `i64`, `u32`, `u64`, `f32`, `f64`, `bool`, `str`, `void`, `Table`, `Pool`, `Handle`, `Slice`, `Option`, `Arena`.
- **Literals**:
  - Integer: decimal (`42`, `1_000_000`), hex (`0xFF`), binary (`0b1010`), optional explicit suffix (`i32`, `i64`, `u32`, `u64`). Default untyped integer context resolves from the required type annotation.
  - Floating-point: `3.14`, `1.0e-5`, optional suffix (`f32`, `f64`). IEEE-754 binary32/binary64.
  - Boolean: `true`, `false`.
  - String: `"..."` with escapes `\n`, `\r`, `\t`, `\\`, `\"`, `\0`, `\u{HEX}`.

---

## 3. Modules & Acyclic Dependency DAG {#modules}

Every `.vuro` source file is a single compilation unit with the mandatory canonical header:

```vuro
module physics::integrator;

import math::vec;
import sim::body;
```

- **Header Ordering**: Exactly one `module a::b;` declaration MUST appear first, followed by zero or more `import x::y;` declarations, followed by `struct` and `fn` declarations.
- **Strict Acyclicity**: The directed graph of `import` edges across a workspace MUST be a Directed Acyclic Graph (DAG). Cycles are rejected deterministically with diagnostic `VURO2001` and a cycle counterexample.
- **Parallel Compilation Contract**: Because module interfaces are fully determined by explicit function signatures and `struct` layouts with no cyclic dependencies or macro expansion, the frontend parses and type/effect-checks independent modules in parallel across worker threads.

---

## 4. Type System & ABI Layout {#types}

### 4.1 Primitive Types

| Type | Size (bytes) | Alignment | Semantics |
| :--- | :---: | :---: | :--- |
| `i32` / `i64` | 4 / 8 | 4 / 8 | Two's-complement signed integer (overflow traps in checked builds, wrapping only via explicit ops) |
| `u32` / `u64` | 4 / 8 | 4 / 8 | Unsigned integer |
| `f32` / `f64` | 4 / 8 | 4 / 8 | IEEE-754 single / double precision floating-point |
| `bool` | 1 | 1 | `false` (`0`) or `true` (`1`) |
| `str` | 16 | 8 | Non-owning immutable UTF-8 view `{ ptr: *const u8, len: u64 }` |
| `void` | 0 | 1 | Unit return type for statements/procedures |

No implicit numeric widening or narrowing is permitted (`i32` never silently widens to `i64` or `f64`).

### 4.2 Value Structs (C-ABI Layout)

```vuro
struct Body {
    x: f64,
    y: f64,
    vx: f64,
    vy: f64,
    mass: f64,
}
```

- Every `struct` is a **value type** with deterministic C-ABI layout (declaration field order, natural alignment padding, identical to C `struct` / Rust `#[repr(C)]`).
- Structs cannot recursively contain themselves directly by value; recursive graphs are modeled explicitly via `Pool<T>` and `Handle<T>`.

### 4.3 Builtin Container & Memory Types

| Type | Representation | Ownership & Lifetime Semantics |
| :--- | :--- | :--- |
| `Table<T>` | Columnar Struct-of-Arrays (SoA) slabs, one 64-byte-aligned contiguous buffer per field of `T`, plus `len: u64`, `cap: u64` | Owned value container; `T` MUST be a flat `struct` of primitives/handles. Supports fused columnar pipelines. |
| `Pool<T>` | Contiguous slot array `{ occupied: bool, gen: u32, value: T }` + O(1) free-slot list | Owned generational arena; never relocates live indices on free. |
| `Handle<T>` | Packed 64-bit value `{ idx: u32, gen: u32 }` (C-ABI 8 bytes, 8-byte aligned) | Copyable typed generational key; validated on every `pool.get(h)` and `pool.free(h)`. |
| `Slice<T>` | Contiguous view `{ ptr: *const T, len: u64 }` | Non-owning lexical view borrowed for the duration of a call or scope. |
| `Option<T>` | Tagged value (`some(val)` \| `none`) | Explicit nullability; no null pointers exist in VURO. |
| `Arena` | Bump-pointer slab allocator handle | Lexical region allocator; freed in O(1) at region exit with zero per-object GC tracing. |

---

## 5. Functions, MVS Exclusivity & Contracts {#functions}

### 5.1 Canonical Function Header

```vuro
fn step_bodies(bodies: inout Table<Body>, dt: f64) -> f64
    effect(pure)
    pre(dt > 0.0)
    post(ke -> ke >= 0.0)
{
    bodies.where(b -> b.mass > 0.0).update(b -> {
        b.x += b.vx * dt;
        b.y += b.vy * dt;
    });
    let ke: f64 = bodies
        .where(b -> b.mass > 0.0)
        .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .sum(v -> v);
    return ke;
}
```

- **Parameters**: Immutable by default (`p: Type`, passed by value or read-only reference according to ABI size). Mutable parameters MUST be marked `q: inout Type` at declaration AND `inout arg` at every call site.
- **Law of Exclusivity (MVS)**: Within any single call expression `f(a1, ..., an)`, if parameter `i` is `inout` and binds root place `P`, NO other argument `j != i` (whether read-only or `inout`) may overlap `P` or any projection of `P`. Violations emit `VURO4001`.
- **Perceus FBIP Reuse**: When a uniquely owned container (`Table<T>`, `Pool<T>`, or `struct`) is consumed at its last use, the compiler inserts functional-but-in-place memory reuse without reference-count cycles or GC pauses.

### 5.2 Preconditions and Postconditions

- `pre(expr)`: Boolean expression evaluated in `effect(pure)` context over function parameters before body execution.
- `post(id -> expr)`: Boolean expression evaluated in `effect(pure)` context binding the return value to `id` upon function exit.
- Contract expressions MUST be `effect(pure)` (`VURO6001`) and type-check to `bool` (`VURO6002`). Violated contracts emit `VURO6003` with a structured `counterexample`.

---

## 6. Statements & Control Flow {#statements}

All statements conform strictly to [grammar.ebnf](grammar.ebnf):

- **Bindings**:
  - `let x: Type = expr;` (immutable binding; reassignment emits `VURO4002`)
  - `let mut x: Type = expr;` (mutable local binding)
- **Assignment**: `lhs = expr;`, `lhs += expr;`, `lhs -= expr;`, `lhs *= expr;`, `lhs /= expr;` where `lhs` is a mutable local, `inout` parameter, or field/index projection thereof.
- **Branching**: `if cond { ... }` or `if cond { ... } else { ... }` (and `else if ...`). Condition MUST have type `bool` (`VURO3002`); braces are mandatory.
- **Loops**:
  - `while cond { ... }` (`cond: bool`)
  - `for i in start..end { ... }` (half-open range `[start, end)` with identical integer type for `start`, `end`, and read-only loop variable `i`)
- **Option Matching**: `match opt { some(v) -> { ... }, none -> { ... } }` (exhaustive, zero-sugar destructuring of `Option<T>`).
- **Return**: `return expr;` (required on all paths when return type is not `void`; `return;` permitted for `void`).
- **Expression Statement**: `expr;` (e.g., `.update(...)` pipeline or `pool.free(h);`).

---

## 7. Columnar `Table<T>` Pipeline Semantics {#pipelines}

For `tbl: Table<T>` (where `T` is a flat value `struct`), VURO defines five canonical zero-allocation pipeline stages:

| Stage | Signature | Required Receiver Access | Semantics |
| :--- | :--- | :--- | :--- |
| `.where(b -> cond)` | `Table<T> -> TableView<T>` | Read (or `inout` if followed by `.update`) | Selects rows where `cond: bool` holds (`pure` predicate). |
| `.update(b -> { ... })` | `TableView<T> -> void` | Mutable (`inout` / `let mut`) | Mutates fields of each selected row `b` in place (`pure` body; row writes MUST stay within `b`). |
| `.map(b -> expr)` | `TableView<T> -> Stream<U>` | Read | Projects each selected row to scalar/value `U` (`pure` expression). |
| `.sum(x -> expr)` | `TableView<T> \| Stream<U> -> N` | Read | Associative numeric reduction over numeric type `N` (`i32`, `i64`, `u32`, `u64`, `f32`, `f64`). |
| `.count()` | `TableView<T> \| Stream<U> -> u64` | Read | Returns exact count of selected rows as `u64`. |

- **Deforestation & Auto-SoA**: Pipeline chains (`.where(...).update(...)`, `.where(...).map(...).sum(...)`, `.where(...).count()`) are fused in HIR into a single strided loop operating directly over contiguous SoA field columns.
- **Row Independence**: Because `.update(b -> { ... })` only reads and mutates row `b`'s own disjoint column addresses in `effect(pure)` context, row iterations satisfy `Specs.EffectSoundness.DisjointOps` and commute identically across arbitrary parallel schedules (`VuroFormal.pure_disjoint_commute`).

---

## 8. Generational `Pool<T>` / `Handle<T>` Operations {#pool}

For a generational arena `pool: Pool<T>` and handle `h: Handle<T>`:

| Operation | Signature | Effect | Runtime & Formal Guarantee |
| :--- | :--- | :---: | :--- |
| `pool.alloc(val)` | `(inout Pool<T>, T) -> Handle<T>` | `pure` | Reuses a free slot preserving its incremented `gen`, or appends a new slot at `gen = 0`. Returns live handle `{ idx, gen }`. |
| `pool.get(h)` | `(Pool<T>, Handle<T>) -> Option<T>` | `pure` | Returns `some(slot.value)` iff `h.idx < pool.len && slot.occupied && slot.gen == h.gen`; otherwise `none`. |
| `pool.free(h)` | `(inout Pool<T>, Handle<T>) -> bool` | `pure` | If `h` is live: clears `occupied = false`, drops value, **strictly increments** `slot.gen += 1`, pushes `h.idx` to freelist, returns `true`. Otherwise no-op returning `false`. |

**Formal Safety Guarantees** (certified by `Specs.HandleSafety` & `VuroFormal.core_soundness`):
- **Zero Use-After-Free** (`VuroFormal.free_invalidates_handle`): Immediately after `pool.free(h)`, `pool.get(h)` is guaranteed to return `none`.
- **Zero ABA Bugs** (`VuroFormal.realloc_rejects_stale_handle`, `VuroFormal.aba_permanent_immunity`): Even if slot `h.idx` is immediately reallocated with a new value at `gen + 1` — and across ANY subsequent sequence of allocations and frees — the stale handle `h = { idx, gen }` is permanently rejected (`none`).
- **Frame Non-Interference** (`VuroFormal.free_preserves_other_handles`, `VuroFormal.alloc_preserves_live_handles`): Freeing or allocating never corrupts unrelated live handles.
- **Runtime Generation Wrap Guard**: On 32-bit `gen` saturation (`u32::MAX - 1`), the runtime retires the slot from reuse (never wrapping `gen` back to a previously issued generation), preserving strict monotonicity in hardware execution.

---

## 9. Algebraic Effect Lattice & Soundness {#effects}

VURO defines a total three-point effect lattice:

$$\text{pure} \le \text{io} \le \text{async}$$

### 9.1 Typing & Call Rules

1. **Subsumption**: A function declared `effect(E_caller)` may call a callee declared `effect(E_callee)` if and only if `Effect.le E_callee E_caller`:
   - `pure` MAY ONLY call `pure` (`VuroFormal.pure_calls_only_pure`).
   - `io` MAY call `pure` or `io`.
   - `async` MAY call `pure`, `io`, or `async`.
2. **Pure Isolation**: An `effect(pure)` function:
   - CANNOT perform host I/O, syscalls, nondeterministic clock/RNG reads, or suspension.
   - CANNOT mutate any external memory outside its explicit `inout` parameters.
   - Produces deterministic outputs determined exclusively by its inputs and `inout` footprints.
3. **Violations**: Calling a higher-effect function from a lower-effect context emits `VURO5001` with a `fix_hint` and `counterexample`.

### 9.2 Formal Verification Mapping (`VuroFormal.core_soundness`)

All core soundness theorems are machine-checked in Lean 4 (`v4.34.0`, zero Mathlib, zero `sorry`, zero custom axioms, verified via `leanchecker`):

| Specification Contract (`formal/Specs/`) | Proven Theorem (`formal/Proofs/`) | Engineering Guarantee |
| :--- | :--- | :--- |
| `Specs.EffectSoundness.EffectLeReflSpec` / `EffectLeTransSpec` / `EffectLeAntisymSpec` | `VuroFormal.effect_le_refl`, `effect_le_trans`, `effect_le_antisym` | Partial-order soundness of `pure <= io <= async` |
| `Specs.EffectSoundness.PureCallsOnlyPureSpec` | `VuroFormal.pure_calls_only_pure` | Static confinement of `effect(pure)` call graphs |
| `Specs.EffectSoundness.EffectJoinLubSpec` | `VuroFormal.effect_join_lub` | Exact join semantics for composite expressions |
| `Specs.EffectSoundness.PureFramePreservationSpec` / `PureStmtFramePreservationSpec` | `VuroFormal.pure_frame_preservation`, `pure_stmt_frame_preservation` | Writes stay strictly inside declared footprint |
| `Specs.EffectSoundness.PureDisjointCommuteSpec` / `PureStmtDisjointCommuteSpec` | `VuroFormal.pure_disjoint_commute`, `pure_stmt_disjoint_commute` | Disjoint `pure` kernels commute identically under parallel scheduling |
| `Specs.HandleSafety.FreeInvalidatesHandleSpec` | `VuroFormal.free_invalidates_handle` | Unconditional Use-After-Free elimination |
| `Specs.HandleSafety.ReallocRejectsStaleHandleSpec` / `AbaPermanentImmunitySpec` | `VuroFormal.realloc_rejects_stale_handle`, `aba_permanent_immunity` | Permanent ABA immunity on slot reuse without tracing GC |
| `Specs.HandleSafety.FreePreservesOtherHandlesSpec` / `AllocPreservesLiveHandlesSpec` | `VuroFormal.free_preserves_other_handles`, `alloc_preserves_live_handles` | Pool mutation non-interference on live handles |
| Conjunction | **`VuroFormal.core_soundness`** | Master Lean 4 oracle target for `PLT-002` |

---

## 10. Structured Diagnostics & Error Code Registry {#diagnostics}

All compiler phases and contract checkers emit newline-delimited or batched JSON conforming strictly to [diagnostics_schema.json](diagnostics_schema.json) with required fields `code`, `severity`, `span`, `message`, `fix_hint`, and `counterexample`.

| Code Range | Subsystem | Representative Codes |
| :--- | :--- | :--- |
| `VURO1000–VURO1999` | Lexer & Parser | `VURO1001` unexpected token; `VURO1002` missing explicit type annotation on `let`; `VURO1003` missing `effect(...)` clause on `fn` |
| `VURO2000–VURO2999` | Module DAG | `VURO2001` cyclic `import` detected; `VURO2002` unresolved module path; `VURO2003` duplicate module declaration |
| `VURO3000–VURO3999` | Type Checker | `VURO3001` type mismatch (no implicit cast); `VURO3002` non-`bool` condition; `VURO3003` unknown field/symbol |
| `VURO4000–VURO4999` | MVS Exclusivity | `VURO4001` overlapping `inout` argument aliasing; `VURO4002` assignment to immutable binding; `VURO4003` missing call-site `inout` marker |
| `VURO5000–VURO5999` | Effect Checker | `VURO5001` effect escalation (`callee > caller`); `VURO5002` non-`pure` pipeline closure; `VURO5003` external mutation in `effect(pure)` |
| `VURO6000–VURO6999` | Contracts | `VURO6001` impure `pre`/`post` predicate; `VURO6002` non-`bool` contract; `VURO6003` contract counterexample violation |
| `VURO7000–VURO7999` | Pool / SoA | `VURO7001` non-flat struct in `Table<T>`; `VURO7002` `Pool<T>` mutation on immutable binding; `VURO7003` handle type mismatch |

### Example Diagnostic Payload

```json
{
  "code": "VURO5001",
  "severity": "error",
  "span": {
    "file": "examples/sim.vuro",
    "start_line": 14,
    "start_col": 5,
    "end_line": 14,
    "end_col": 24,
    "byte_start": 312,
    "byte_end": 331
  },
  "message": "effect(pure) function 'step_bodies' cannot call effect(io) function 'log_energy'",
  "fix_hint": {
    "summary": "Change caller effect to effect(io) or remove the I/O call from the pure kernel.",
    "confidence": "maybe_incorrect",
    "edits": [
      {
        "file": "examples/sim.vuro",
        "byte_start": 102,
        "byte_end": 114,
        "replacement": "effect(io)"
      }
    ]
  },
  "counterexample": {
    "kind": "effect_violation",
    "violated_contract": "Effect.le Effect.io Effect.pure",
    "inputs": [
      { "name": "caller", "type": "Effect", "value": "pure (rank 0)" },
      { "name": "callee", "type": "Effect", "value": "io (rank 1)" }
    ],
    "trace": ["step_bodies [pure] -> log_energy [io]"],
    "observed": "rank 1 <= rank 0 is false"
  },
  "spec_ref": "vuro_spec_v1#effects"
}
```
