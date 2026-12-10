# Hylo (`C-MVS`) — Mutable Value Semantics, Parameter Conventions & Zero-Lifetime Projections

- **Source**: `https://github.com/hylo-lang/hylo` (resolves via GitHub redirect to `hylo-lang/hylo-old`, default branch `main`)
- **Pinned Commit**: `432a834b46f670b2d023c6ca413c6855e0f5b09e` (2026-11-21)
- **License**: `Apache-2.0`
- **Retrieved**: `2026-12-08`
- **Governs**: `M-001`, `PLT-002`, `PLT-005`, `MIG-001`

## What

Hylo enforces Mutable Value Semantics (MVS) statically without lifetime parameters (`'a`), reference types, or a tracing garbage collector. All storage is owned by lexical bindings (`var`, `let`, `inout`, `sink`) or parameters, and every value access is classified by a 5-case `AccessEffect` bitflag (`Sources/FrontEnd/AccessEffect.swift:2-18`): `let` (immutable borrow, `1`), `set` (write-only initialization, `2`), `inout` (exclusive mutable borrow, `4`), `sink` (consuming move, `8`), and `yielded` (context-dependent capability resolved per call site, `16`).

### Entry Points & IR Verification Pipeline
- **Frontend types**: `ParameterType` pairs an `AccessEffect` with a `bareType` (`Sources/FrontEnd/Types/ParameterType.swift:4-29`); `RemoteType` represents projected parts with the same `AccessEffect` + `bareType` pair (`Sources/FrontEnd/Types/RemoteType.swift:2-22`).
- **Mandatory IR analysis sequence** (`Sources/IR/Module.swift:129-149`):
  1. `removeDeadCode` (`:139`)
  2. `reifyCallsToBundles` (`:140`) — resolves method/subscript bundles to concrete `AccessEffect` variants
  3. `reifyAccesses` (`:141`, `Sources/IR/Analysis/Module+AccessReification.swift:57-155`) — narrows multi-capability `Access` / `ProjectBundle` sets to a single concrete `AccessEffect`
  4. `simplify` (`:142`)
  5. `closeBorrows` (`:143`, `Sources/IR/Analysis/Module+CloseBorrows.swift:10-90`) — computes `extendedLiveRange` and inserts `end_borrow`, `end_project`, `close_capture`, `close_union` at the exact last-use boundaries
  6. `normalizeObjectStates` (`:144`, `Sources/IR/Analysis/Module+NormalizeObjectStates.swift`, documented in `Docs/DefiniteInitialization.md:39-116`) — abstract interpretation verifying Definite Initialization (DI) and inserting `deinit`
  7. `ensureExclusivity` (`:145`, `Sources/IR/Analysis/Module+Ownership.swift:11-390`) — fixed-point abstract interpretation enforcing the Law of Exclusivity (LoE) across places, subfields, reborrows, and projections
  8. `checkYieldCoherence` (`:146`, `Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`) — verifies every path through a subscript executes `yield` exactly once (never zero, never in a loop, never twice)
- **Projections (Subscripts) & Zero-Lifetime Borrowing**: Instead of returning first-class references with explicit lifetime annotations, Hylo exposes borrowed parts via `subscript` projections (`Docs/Subscripts.md:3-85`, `Sources/IR/Analysis/ProjectionElaboration.swift:11-120`). A subscript runs up to `yield` (ramp), transfers the projected place to the caller's continuation/plateau, and resumes after `end_project` (slide) to clean up temporary storage.
- **LLVM ABI Lowering** (`Sources/CodeGen/LLVM/Transpilation.swift:294-304`, `:551-638`): Every function parameter and hidden return slot (`set` parameter appended last) is lowered to an LLVM `ptr` annotated with `noalias` and `nofree`, plus `nocapture` on non-subscripts and `readonly` on `let` parameters.
- **Dependencies, Side Effects & Risks**:
  - Depends on whole-function CFG dominator/BFS analysis (`Sources/IR/Analysis/AbstractInterpreter.swift`, `ControlFlowGraph.swift`) and SwiftyLLVM for codegen.
  - Risks/unknowns in upstream snapshot: projection elaboration via ramp/plateau/slide continuations is still gated behind `canLowerProjections` for non-legacy projection test cases (`Sources/IR/Analysis/ProjectionElaboration.swift:6-9`), while `declareSubscript` still uses a coroutine-style `(slide, projected_ptr)` frame buffer (`Sources/CodeGen/LLVM/Transpilation.swift:570-589`).

## How

- Encode parameter and projection passing conventions as an ordered bitmask lattice (`let < set < inout < sink < yielded`) so capability promotion and reborrow strength checks reduce to integer bit operations — evidence: `Sources/FrontEnd/AccessEffect.swift:2-39` and `Sources/FrontEnd/AccessEffectSet.swift:4-45` (`filter(strongerOrEqualTo:)` uses `rawValue & ~(k.rawValue - 1)`).
- Delay capability resolution from AST/IR emission to a dedicated `reifyAccesses` pass that inspects every transparent-offset client (`AdvancedByStrides`, `OpenCapture`, `OpenUnion`, etc.) before committing an `Access` or `ProjectBundle` to a singleton `AccessEffect` — evidence: `Sources/IR/Operands/Instruction/Access.swift:5-18` and `Sources/IR/Analysis/Module+AccessReification.swift:58-180`.
- Terminate borrows eagerly at their exact non-lexical last use rather than lexical block exit by computing `extendedLiveRange` and placing `EndAccess`/`EndProject` on upper boundaries (or deleting unused borrows with a warning) — evidence: `Sources/IR/Analysis/Module+CloseBorrows.swift:18-105` and `Tests/HyloTests/TestCases/Lowering/Ownership.hylo:10-22`.
- Enforce the Law of Exclusivity via abstract interpretation over disjoint place paths (`SubfieldView` appends field offsets to `AbstractLocation`), allowing concurrent `let` borrows or disjoint mutable field borrows while rejecting overlapping mutable/immutable accesses — evidence: `Sources/IR/Analysis/Module+Ownership.swift:56-131`, `:281-296`, and `Tests/HyloTests/TestCases/Lowering/Ownership.hylo:24-92` (`f1` disjoint mutable fields pass; `f4`/`f5` overlapping accesses diagnose errors).
- Support nested reborrowing by tracking the immediate `reborrowedSource` and temporarily replacing the outer unique borrower with the inner borrower until `EndAccess` restores the outer borrower — evidence: `Sources/IR/Analysis/Module+Ownership.swift:106-124`, `:195-210`, `:384-390`, and `Tests/HyloTests/TestCases/Lowering/Ownership.hylo:37-52` (`f2`).
- Prevent dangling references without lifetime syntax by enforcing 1-`yield` path coherence on subscripts and forbidding consumption/escape of `let` projections — evidence: `Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`, `Docs/Subscripts.md:60-64`, and `Tests/HyloTests/TestCases/Lowering/ProjectionEscape.hylo:9-13`.
- Treat return values uniformly as a caller-provided `set` parameter in both exclusivity analysis and LLVM codegen, eliminating separate return-value ownership machinery — evidence: `Sources/IR/Analysis/Module+Ownership.swift:327-338` (`addParameter(.set, function.output, ...)`), `Sources/CodeGen/LLVM/Transpilation.swift:294-304`, and `:556-604`.
- Propagate static Law of Exclusivity guarantees directly into LLVM IR optimizer attributes (`noalias`, `nofree`, `nocapture`, and `readonly` for `let`) on every lowered pointer parameter — evidence: `Sources/CodeGen/LLVM/Transpilation.swift:599-638`.
- Allocate local binding storage conditionally on value category (no stack slot for pure lvalue `let` bindings, `T` slot for rvalue `let`/`var`, `Optional<T>` slot for control-flow-mixed lvalue/rvalue `let` bindings) — evidence: `Docs/LocalBindings.md:71-117`.
- Departures/unfinished areas in upstream: `ensureExclusivity` leaves constant-base `AdvancedByStrides`, `SubfieldView`, and `WrapExistentialPlace` as `UNIMPLEMENTED()` (`Sources/IR/Analysis/Module+Ownership.swift:136-139`, `:283-286`, `:303-306`), and continuation-based projection lowering is still opt-in per test path (`Sources/IR/Analysis/ProjectionElaboration.swift:5-9`) — evidence: `Sources/IR/Analysis/Module+Ownership.swift:136-139` and `Sources/IR/Analysis/ProjectionElaboration.swift:5-9`.

## Why

### Second-class projections (`subscript` + `yield`) instead of first-class lifetime-annotated references
- driver: Eliminate lifetime annotation syntax (`'a`, `'b: 'a`) and cross-function borrow graphs while still supporting zero-copy read/write access into aggregates and containers (`Docs/Subscripts.md:3-85`, `Tests/HyloTests/TestCases/Lowering/ProjectionEscape.hylo:1-13`).
- alternatives: Rust-style first-class references `&'a T` / `&'a mut T` — worse here because returning references across function boundaries forces lifetime parameters into function signatures, struct fields, and generic traits, complicating both human ergonomics and AI-native canonical code synthesis.
- tradeoff: Borrowed views cannot be stored inside general heap structs or returned across arbitrary non-structured scopes; long-lived graph edges require value handles/indices instead of raw references.
- significance: Decouples local zero-copy access (lexical/structured projections) from long-lived identity (explicit handles), which directly underpins VURO's `memory_paradigm=route_x_mvs_pool_arena` decision (`Pool<T>/Handle<T>` + MVS with zero `'a` annotations).
- level: V (`Docs/Subscripts.md:3-85`, `Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`)

### Two-phase IR access reification (`AccessEffectSet` -> singleton `AccessEffect`) before exclusivity checking
- driver: Hylo source syntax keeps access capabilities implicit (e.g., a `let` binding may silently need `sink` if it escapes, or a subscript bundle may serve `let`, `inout`, or `set` depending on downstream usage) (`Sources/IR/Operands/Instruction/Access.swift:5-10`, `Sources/IR/Analysis/Module+AccessReification.swift:58-78`).
- alternatives: Requiring explicit user annotations on every local binding/call site or performing simultaneous type+exclusivity inference in the AST — worse here because explicit annotations add syntactic noise and AST-level checking cannot track per-field initialization or control-flow-sensitive last uses (`Docs/LocalBindings.md:16-18`).
- tradeoff: Introduces an extra mandatory fixed-point worklist pass (`reifyAccesses`) and forces `ensureExclusivity` and `normalizeObjectStates` to run after IR lowering rather than during typechecking (`Sources/IR/Module.swift:139-146`).
- significance: Separates syntactic capability polymorphism from the core soundness proof; if `reifyAccesses` is bypassed or misordered before `closeBorrows`, `s.capabilities.uniqueElement!` traps and exclusivity diagnostics lose precision.
- level: V (`Sources/IR/Operands/Instruction/Access.swift:5-10`, `Sources/IR/Module.swift:139-146`)

### Non-lexical borrow closing (`extendedLiveRange`) prior to exclusivity checking
- driver: Lexical-scope borrow lifetimes falsely reject sequential mutations after a borrow's final read (e.g., reading `let s0 = s.0` and later calling `modify(&s)` in the same block) (`Tests/HyloTests/TestCases/Lowering/Ownership.hylo:9-22`, `Sources/IR/Analysis/Module+CloseBorrows.swift:6-59`).
- alternatives: Closing borrows only at lexical block exit — worse here because developers must artificially introduce nested `{ ... }` scopes around every temporary `let`/`inout` projection before mutating the parent aggregate.
- tradeoff: Requires CFG liveness/dominance computation to compute `extendedLiveRange` upper boundaries and insert `EndAccess`/`EndProject` on all control-flow exits, and interacts tightly with deinitialization ordering (`Docs/Subscripts.md:6-7`, `Sources/IR/Analysis/Module+CloseBorrows.swift:65-105`).
- significance: Demonstrates that non-lexical lifetimes (NLL) are purely an intraprocedural CFG pass when projections cannot escape, making static exclusivity ergonomic without lifetime annotations.
- level: V (`Sources/IR/Analysis/Module+CloseBorrows.swift:6-36`, `Tests/HyloTests/TestCases/Lowering/Ownership.hylo:9-22`)

### Uniform pass-by-pointer LLVM ABI with `noalias`/`nocapture`/`readonly` attributes
- driver: Provide a uniform ABI across concrete and generic/existential types where return values are caller-allocated `set` slots and every parameter obeys the static Law of Exclusivity (`Sources/CodeGen/LLVM/Transpilation.swift:291-304`, `:556-638`).
- alternatives: Passing small scalar/aggregate values by register in the frontend lowering (System V / Win64 ABI classification) — likely worse for an early generic compiler because uniform pointer-based parameters simplify polymorphic/existential witness dispatch and avoid ABI-specific register packing logic before LLVM's `sroa`/`argpromotion`/inlining passes run.
- tradeoff: Non-inlined calls passing small scalars (`Int`, `Bool`, small structs) incur stack `alloca`/store/load overhead unless interprocedural LLVM passes (`argpromotion`, inlining) rewrite them; VURO should pass trivially copyable small scalars/handles by SSA value at the MLIR layer while retaining `noalias`/`readonly` for aggregate `let`/`inout`/`set` buffers.
- significance: Proves that static MVS exclusivity legally unlocks LLVM `noalias` + `readonly` + `nocapture` on every non-escaping parameter, giving LLVM/MLIR alias analysis aliasing precision comparable to Fortran `restrict` / Rust `&mut` without unsafe hints.
- level: I (uniform pointer ABI and attribute mapping are verified in `Sources/CodeGen/LLVM/Transpilation.swift:294-304,599-638`; rationale vs register-passing ABI is inferred, likely because of uniform generic lowering simplicity)

### Mandatory single-`yield` path coherence for subscripts (`ramp`/`slide` lowering)
- driver: Subscripts must project a valid place on every execution path without looping yields so callers can safely compile projections to structured ramp/plateau/slide continuations or fixed stack sessions (`Docs/Subscripts.md:4,60-85`, `Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`).
- alternatives: General stackful/multi-yield coroutines or heap-allocated generator frames — worse here because arbitrary multi-yield control flow breaks single-borrow lifetime scoping and requires heap allocation or dynamic frame management on every indexing operation.
- tradeoff: Subscripts cannot yield zero times (e.g., optional lookup must yield an `Optional` or return via another mechanism) or yield multiple elements in a loop (iterators cannot be expressed as a single subscript).
- significance: Constraining projections to affine-once yields reduces coroutine lowering to zero-heap-allocation stack continuations (`Docs/Subscripts.md:67-80`), ensuring `a[i]` indexing has zero runtime allocation cost.
- level: V (`Docs/Subscripts.md:4,60-85`, `Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`)
