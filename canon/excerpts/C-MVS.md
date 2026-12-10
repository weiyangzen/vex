# Canon Excerpt `C-MVS` — Hylo Mutable Value Semantics & Zero-Lifetime ABI

```yaml
id: C-MVS
locator: https://github.com/hylo-lang/hylo (GitHub redirect target: hylo-lang/hylo-old)
version: 432a834b46f670b2d023c6ca413c6855e0f5b09e
retrieved: 2026-12-08
mode: extracted
level: V
license: Apache-2.0
governs: [M-001, PLT-002, PLT-005, MIG-001]
companion_learn_note: Docs/learn/files/hylo/mvs_abi_learn.md
```

## Normative Summary

Hylo implements Mutable Value Semantics (MVS) with **zero lifetime annotations (`'a`)** by pairing a 5-element ordered `AccessEffect` bitmask (`let=1 < set=2 < inout=4 < sink=8 < yielded=16`, `Sources/FrontEnd/AccessEffect.swift:2-39`) with a fixed mandatory IR verification pipeline (`Sources/IR/Module.swift:129-149`): access reification (`Module+AccessReification.swift`), non-lexical borrow closing via `extendedLiveRange` (`Module+CloseBorrows.swift`), definite initialization & deinit synthesis (`Module+NormalizeObjectStates.swift`), fixed-point Law of Exclusivity verification over place/subfield paths (`Module+Ownership.swift`), and single-`yield` path coherence for structured projections (`Module+CheckYieldCoherence.swift`). Static exclusivity then lowers directly to LLVM `noalias`, `nofree`, `nocapture`, and (`let`-only) `readonly` pointer attributes (`Sources/CodeGen/LLVM/Transpilation.swift:551-638`).

## How to apply

### Conditions & Governed VURO Rules
1. **Language Spec & Formal Soundness (`PLT-002`)**:
   - Define VURO parameter passing strictly via canonical `AccessEffect` modes (`let`, `inout`, `set`, `sink`; no user-authored lifetime parameters `'a` and no escaping raw references).
   - Model return values as caller-owned `set` output slots in the operational semantics and Lean 4 soundness proofs, matching `Sources/IR/Analysis/Module+Ownership.swift:327-338`.
   - Restrict borrowed projections (`subscript` / view accessors) to **second-class, non-escaping, single-yield** regions (`Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`, `Tests/HyloTests/TestCases/Lowering/ProjectionEscape.hylo:1-13`). Long-lived cross-entity edges MUST use generational `Handle<T>` (`C-SOA`), never escaping borrows.
2. **Parallel Rust Frontend & MVS Checker (`PLT-005`)**:
   - Run capability/exclusivity checking on lowered per-function IR/HIR rather than raw AST so per-field initialization, subfield disjointness (`SubfieldView`), and control-flow merges are tracked accurately (`Docs/LocalBindings.md:16-18`, `Sources/IR/Analysis/Module+Ownership.swift:281-296`).
   - Preserve Hylo's mandatory pass ordering: **bundle/access reification -> non-lexical borrow closing (`extendedLiveRange`) -> definite initialization -> Law of Exclusivity -> yield coherence** (`Sources/IR/Module.swift:139-146`).
   - Implement nested reborrowing by tracking immediate `reborrowedSource` and temporarily transferring the unique borrower slot until `EndAccess` (`Sources/IR/Analysis/Module+Ownership.swift:106-124,195-210,384-390`).
   - Emit deterministic JSON fix-hints identifying the conflicting access span and earliest legal borrow-end point (`PLT-005`).
3. **ABI & MLIR Lowering Alignment (`PLT-002`, downstream `PLT-007`)**:
   - Emit LLVM/MLIR `noalias`, `nofree`, and `nocapture` on every non-escaping aggregate parameter and `readonly` on `let` parameters (`Sources/CodeGen/LLVM/Transpilation.swift:599-638`).
   - **Intentional VURO Departure**: Unlike Hylo's uniform pass-everything-by-pointer LLVM lowering (`Transpilation.swift:294-304,557`), VURO MUST pass trivially copyable scalars and 32-bit `Handle<T>` values as direct SSA register values in MLIR, reserving `noalias`/`readonly` pointer ABI for aggregates and `inout`/`set` places.
4. **TS/JS -> VURO Migration Codemod (`MIG-001`)**:
   - Lower mutated JS object parameters to `inout` when mutation stays local and non-aliasing; when two parameters or closures may alias the same mutable JS object, rewrite the container to `Pool<T>` and pass 32-bit `Handle<T>` values by `let` instead of emitting illegal overlapping `inout` borrows.

### Common Misreadings
- **Misreading**: "`let` in MVS means passing a deep copy by value." **Correction**: `let` is an immutable borrow (`readonly noalias ptr` or register value), NOT an eager copy (`Sources/CodeGen/LLVM/Transpilation.swift:624-638`, `Docs/LocalBindings.md:71-75`).
- **Misreading**: "Zero lifetime annotations means lexical-scope-only borrows." **Correction**: Hylo computes non-lexical `extendedLiveRange` in `Module+CloseBorrows.swift:22-105` so sequential reads followed by mutation in the same block compile cleanly (`Tests/HyloTests/TestCases/Lowering/Ownership.hylo:10-22`).
- **Misreading**: "Subscripts are general generators." **Correction**: Every CFG path through a subscript MUST execute `yield` exactly once; zero yields or yields inside loops are hard compile errors (`Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`).

### Compliance Verification
- Reject overlapping `(let, inout)` and `(inout, inout)` accesses on identical or ancestor/descendant field paths while accepting disjoint sibling field `inout` borrows (`Ownership.hylo:24-92` parity tests in `PLT-005`).
- Reject escaping `let`/`inout` projections (`ProjectionEscape.hylo` parity test) and paths with `0` or `>=2` yields.
- FileCheck MLIR/LLVM IR output for `noalias` + `readonly` on aggregate `let` parameters and `noalias` + `nocapture` on `inout`/`set` parameters.

## Why authoritative

- **Primary source (`level: V`)**: Directly extracted from the official Hylo compiler implementation and design specifications at pinned commit `432a834b46f670b2d023c6ca413c6855e0f5b09e` (Apache-2.0):
  - `Sources/FrontEnd/AccessEffect.swift:2-39` and `Sources/FrontEnd/AccessEffectSet.swift:4-103`
  - `Sources/IR/Module.swift:129-149`
  - `Sources/IR/Analysis/Module+AccessReification.swift:57-180`
  - `Sources/IR/Analysis/Module+CloseBorrows.swift:10-105`
  - `Sources/IR/Analysis/Module+Ownership.swift:11-390`
  - `Sources/IR/Analysis/Module+CheckYieldCoherence.swift:30-103`
  - `Sources/CodeGen/LLVM/Transpilation.swift:294-304,551-638`
  - `Docs/Subscripts.md:1-125`, `Docs/DefiniteInitialization.md:39-120`, `Docs/LocalBindings.md:1-117`
  - `Tests/HyloTests/TestCases/Lowering/Ownership.hylo`, `Sink.hylo`, `ProjectionEscape.hylo`
- **Authority scope**: Hylo is the reference production compiler formalizing Dave Abrahams / Dimi Racordon's Mutable Value Semantics without lifetime syntax; its verified pass ordering and `noalias`/`readonly` codegen guarantees directly govern VURO's `DECIDE memory_paradigm=route_x_mvs_pool_arena` and `DECIDE surface_paradigm=ai_native_canonical_zero_sugar`.
