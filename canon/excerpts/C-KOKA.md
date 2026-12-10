# Canon Excerpt `C-KOKA` — Perceus Reference Counting, Reuse/FBIP & Algebraic Effect Evidence Passing

```yaml
id: C-KOKA
locator: https://github.com/koka-lang/koka
version: a73c1c107e6371bcc7afa1167e0c50a75bc1df40
retrieved: 2026-12-08
mode: extracted
level: V
license: Apache-2.0
governs: [M-001, PLT-002, PLT-004, PLT-005, PLT-006, GPU-001]
companion_learn_note: Docs/learn/files/koka/perceus_effects_learn.md
```

## Normative Summary

Koka demonstrates two production-grade compiler/runtime foundations verified at commit `a73c1c107e6371bcc7afa1167e0c50a75bc1df40`:
1. **Perceus Precise Reference Counting + FBIP Reuse** (`src/Backend/C/FromCore.hs:89-99`, `Parc.hs`, `ParcReuse.hs`, `ParcReuseSpec.hs`, `src/Core/Borrowed.hs`, `src/Core/CheckFBIP.hs`, `kklib/include/kklib.h`, `kklib/src/refcount.c`): reverse-order exact liveness drops garbage at last use, pairs matched deconstructions with same-size allocations into `kk_reuse_t` tokens (`kk_block_alloc_at`), elides unchanged field writes, checks `fip`/`fbip` linearity statically, and uses a zero-based signed 32-bit refcount (`0` = unique, `>0` = local shared, `<0` = thread-shared atomic/sticky) so single-threaded operations pay zero atomic RMW overhead.
2. **Generalized Evidence Passing for Algebraic Effects** (`src/Core/Monadic.hs`, `src/Core/MonadicLift.hs`, `src/Core/AnalysisResume.hs`, `lib/std/core/hnd.kk`, `lib/std/core/inline/hnd.h`): effect handlers pass existential evidence quadruples `(htag, marker, hnd, evv)` in a thread-local evidence vector (`ctx->evv`, optimized to an unboxed single `ev` when depth is 1) and compile `ResumeTail` clauses (`clause-tail1`, `clause-tail-noop1`) directly in-place with zero continuation capture.

## How to apply

### Conditions & Governed VURO Rules
1. **Language Spec & Effect Soundness (`PLT-002`)**:
   - Make effect rows explicit on every function signature (`effect(pure)` vs named capability effects such as `IO`, `Alloc`, `Throw`, `Async`).
   - Require `Core.AnalysisResume`-style static resumption classification (`ResumeTail`, `ResumeNever`, `ResumeOnce`, `ResumeNormal`) in the VURO core calculus so tail-resumptive and aborting handlers have a formal zero-continuation semantics (`src/Core/AnalysisResume.hs:34-140`, `lib/std/core/hnd.kk:679-696`).
   - Specify `fip` / `fbip` / `fip(n)` as checkable function contracts verifying linear use of owned arguments and bounded constructor allocation (`src/Core/CheckFBIP.hs:76-118`, `samples/learn/fip.kk:21-75`).
2. **Zero-GC Memory Substrate (`PLT-004`)**:
   - Adopt Koka's **zero-based signed 32-bit RC header** for Perceus-managed immutable/tree values: `0` = unique (`kk_block_is_unique` is a single relaxed `== 0` check), positive `[1..INT32_MAX]` = non-atomic thread-local RC, negative = atomic thread-shared RC growing downward with sticky overflow guard (`kklib/include/kklib.h:102-148,306-312`, `kklib/src/refcount.c:98-149`).
   - Adopt `kk_block_fast_drop_free` tail-loop freeing (`scan_fsize <= 2`) plus pointer-reversal stackless freeing for deep trees so dropping a million-node list never overflows the C/native call stack (`kklib/src/refcount.c:43-94`).
   - Adopt `kk_block_alloc_at(reuse_token, ...)` fast-path in-place overwrite (`kklib/include/kklib.h:624-641`).
   - **Intentional VURO Boundary**: Never use Perceus RC for cyclic mutable graphs; route cyclic/graph entities strictly to generational `Pool<T>/Handle<T>` (`C-SOA`).
3. **Frontend Effect & FBIP Checking (`PLT-005`)**:
   - Track per-parameter ownership (`Borrow` vs `Own`, matching `src/Core/Borrowed.hs:49-93`) coupled with Hylo MVS `let`/`sink` (`C-MVS`) so read-only calls never emit `dup`/`drop`.
   - Enforce `CheckFBIP` statically on functions marked with in-place contracts and emit machine-readable JSON fix-hints when statement ordering breaks uniqueness (e.g., use-after-reuse hazards as in `samples/learn/fip.kk:57-61`).
4. **`VuroHIR` Semantic Optimizer (`PLT-006`)**:
   - Keep Perceus lowering strictly three-stage: (1) reverse-order exact-liveness `dup`/`drop` insertion (preserving pattern guard free variables, `Parc.hs:262-273`), (2) forward size-matched `drop_reuse` -> `alloc_at` token pairing (`ParcReuse.hs:244-319`), and (3) partial-field reuse specialization skipping unchanged fields (`ParcReuseSpec.hs:38-75`).
   - Eliminate all evidence-vector lookups and monadic yield checks on `effect(pure)` and statically monomorphized `ResumeTail` functions (`src/Compile/Optimize.hs:113-118`, `lib/std/core/hnd.kk:682-690`).
5. **Multi-Core Work-Stealing & Auto-Parallelism (`GPU-001`)**:
   - Use `effect(pure)` (empty effect row, zero evidence vector required) as the formal gate certifying safe automatic work-stealing parallelization across 32 threads on `sansha-249` (and GPU offload eligibility in `GPU-003`).
   - Before handing a Perceus-managed immutable tree to another worker thread, promote its reachable header refcounts into the negative atomic range (release/acquire on final drop, `kklib/src/refcount.c:140-149`), keeping all worker-local allocations non-atomic (`>= 0`).

### Common Misreadings
- **Misreading**: "Perceus lives in `src/Core/Perceus.hs`." **Correction**: In upstream Koka, Perceus lives in `src/Backend/C/Parc.hs`, `ParcReuse.hs`, and `ParcReuseSpec.hs`, supported by `src/Core/Borrowed.hs` and `src/Core/CheckFBIP.hs`.
- **Misreading**: "Perceus RC requires atomic operations on every `dup`/`drop`." **Correction**: Thread-local objects stay `>= 0` and use plain non-atomic arithmetic; atomics trigger only when `rc < 0` (`kklib/src/refcount.c:101-130`).
- **Misreading**: "Algebraic effects always allocate continuations or switch stacks." **Correction**: Tail-resumptive handlers (`ResumeTail`) run directly in-place on the native stack via `clause-tail1` / `clause-tail-noop1` without capturing any continuation (`lib/std/core/hnd.kk:682-691`).

### Compliance Verification
- Verify via `PLT-004`/`PLT-006` benchmarks (e.g., `rbtree-fbip` / list reversal parity with `samples/learn/fip.kk`) that `fip` functions perform **0 heap allocations** and **0 atomic RMWs** when inputs are unique at runtime.
- Verify that pattern guards reading outer variables never trigger use-after-free (`Parc.hs:262-273` regression test).
- Verify that `effect(pure)` and `ResumeTail` capability calls compile to zero `evv` allocations and zero continuation frames in emitted MLIR/LLVM IR.

## Why authoritative

- **Primary source (`level: V`)**: Directly extracted from Koka's canonical compiler and `kklib` C runtime at pinned commit `a73c1c107e6371bcc7afa1167e0c50a75bc1df40` (Apache-2.0):
  - `src/Compile/Optimize.hs:56-120`
  - `src/Backend/C/FromCore.hs:89-99`
  - `src/Backend/C/Parc.hs:10-21,55-98,239-298`
  - `src/Backend/C/ParcReuse.hs:92-105,123-180,244-330`
  - `src/Backend/C/ParcReuseSpec.hs:25,38-95`
  - `src/Core/Borrowed.hs:49-110`
  - `src/Core/CheckFBIP.hs:55-140`
  - `src/Core/Monadic.hs:52-112`, `src/Core/MonadicLift.hs:43-105`, `src/Core/AnalysisResume.hs:34-140`
  - `lib/std/core/hnd.kk:20-75,679-696`, `lib/std/core/inline/hnd.h:17-130`
  - `kklib/include/kklib.h:102-148,306-312,624-641`, `kklib/src/refcount.c:43-149`
  - `samples/learn/fip.kk:1-75`
- **Authority scope**: Koka is the origin implementation of both Perceus/FBIP (PLDI'21 / ICFP'23 / PLDI'24) and Generalized Evidence Passing (ICFP'21), making its pass decomposition, signed RC state machine, and resumption lattice directly authoritative for VURO's zero-GC memory substrate (`PLT-004`), optimizer (`PLT-006`), and `pure` parallel scheduler (`GPU-001`).
