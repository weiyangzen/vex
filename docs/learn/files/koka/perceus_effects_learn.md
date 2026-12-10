# Koka (`C-KOKA`) — Perceus Reference Counting, Reuse/FBIP & Algebraic Effect Evidence Passing

- **Source**: `https://github.com/koka-lang/koka` (default branch `dev`/`HEAD`)
- **Pinned Commit**: `a73c1c107e6371bcc7afa1167e0c50a75bc1df40` (2026-12-02)
- **License**: `Apache-2.0`
- **Retrieved**: `2026-12-08`
- **Governs**: `M-001`, `PLT-002`, `PLT-004`, `PLT-005`, `PLT-006`, `GPU-001`

## What

Koka combines two tightly co-designed compiler/runtime mechanisms that eliminate tracing GC pauses and enable zero-overhead structured effects: (1) **Perceus** precise automatic reference counting with constructor reuse and Functional-But-In-Place (FBIP/FIP) verification, and (2) **Generalized Evidence Passing** for algebraic effect handlers with tail-resumptive in-place execution. Note on repo layout: Perceus is implemented under `src/Backend/C/` (`Parc.hs`, `ParcReuse.hs`, `ParcReuseSpec.hs`) rather than `src/Core/Perceus.hs`, cooperating with `src/Core/Borrowed.hs` and `src/Core/CheckFBIP.hs`, while effect compilation spans `src/Core/Monadic.hs`, `src/Core/MonadicLift.hs`, `src/Core/AnalysisResume.hs`, `lib/std/core/hnd.kk`, and `lib/std/core/inline/hnd.h`.

### Entry Points & Compilation Pipeline
- **Shared Core optimization & effect lowering** (`src/Compile/Optimize.hs:56-120`):
  - Runs unrolling, inlining, specialization, function lifting, and tail-call-modulo-cons (`Core.CTail.ctailOptimize`, `:110-111`), then transforms effectful code via `Core.Monadic.monTransform` (`:116`, `src/Core/Monadic.hs:52-112`) and `openResolve` (`:117`), followed by `Core.MonadicLift.monadicLift` (`src/Core/MonadicLift.hs:43-105`) to lift continuations cleanly for yielding bindings (`bind`/`bind2`).
  - `Core.AnalysisResume.analyzeResume` (`src/Core/AnalysisResume.hs:34-140`) classifies each handler clause into a `ResumeKind` lattice (`ResumeNever`, `ResumeTail`, `ResumeScopedOnce`, `ResumeScoped`, `ResumeOnce`, `ResumeNormal`).
  - `Core.CheckFBIP.checkFBIP` (`src/Core/CheckFBIP.hs:55-140`) statically checks `fip`/`fbip`/`fip(n)` functions for linear ownership, bounded constructor allocation, and absence of hidden allocations (such as allocating closures).
- **C Backend Perceus pipeline** (`src/Backend/C/FromCore.hs:89-99`):
  1. `boxCore` (`:91`) — inserts explicit boxing/unboxing
  2. `borrowedExtendICore` (`:92`, `src/Core/Borrowed.hs:49-93`) — loads per-function `[ParamInfo]` (`Borrow` vs `Own`) and `Fip` metadata
  3. `parcCore` (`:93`, `src/Backend/C/Parc.hs:55-98`, `:239-298`) — reverse-order liveness pass inserting minimal `dup`/`drop` at exact last uses and specializing drops using pattern `ShapeMap`
  4. `parcReuseCore` (`:95`, `src/Backend/C/ParcReuse.hs:123-330`) — pairs matched/dropped constructors with same-size allocations into `kk_reuse_t` tokens (`is_unique ? reuse_in_place : decref_and_alloc`)
  5. `parcReuseSpecialize` (`:97`, `src/Backend/C/ParcReuseSpec.hs:38-95`) — specializes `alloc_at` calls to skip rewriting unchanged constructor fields and tags (`genConFieldsAssign`, `genConTagFieldsAssign`, `genConTagScanFieldsAssign`)
- **Runtime primitives (`kklib` & `hnd`)**:
  - 64-bit object header `kk_header_t` (`kklib/include/kklib.h:136-148`) packs `scan_fsize` (1B), `_field_idx` (1B, for context paths & stackless freeing), `tag` (2B), and signed 32-bit `_Atomic(kk_refcount_t)` (`0` = unique, `>0` = single-threaded shared, `<0` = thread-shared atomic or sticky overflow, `kklib/src/refcount.c:98-149`).
  - Thread-local evidence vector `ctx->evv` in `lib/std/core/inline/hnd.h:17-130` holds either a single `ev` directly or a `kk_evv_vector_t` sorted vector of quadruples `(htag, marker, hnd, evv)` (`lib/std/core/hnd.kk:47-75`).
- **Dependencies, Side Effects & Risks**:
  - Runtime relies on `mimalloc` (`kklib/mimalloc`) for fast small-block allocation/deallocation when reuse tokens are `NULL` (`kk_reuse_null`).
  - Risks/unknowns: Perceus is strictly sound for acyclic algebraic data types; cyclic mutable graphs require non-RC arenas/pools (which VURO addresses via `Pool<T>/Handle<T>`). Also, non-tail-resumptive multi-shot handlers still yield and build continuation chains (`yield-to` / `yield-extend`).

## How

- Traverse expressions in reverse order inside `parcCore` to compute exact live variable sets in one pass while keeping borrowed/owned environments immutable per scope — evidence: `src/Backend/C/Parc.hs:14-21`, `:66-74`, and `:239-280`.
- Preserve guard-referenced free variables across pattern matching so non-pattern variables read inside branch guards are not prematurely dropped before the guard executes — evidence: `src/Backend/C/Parc.hs:262-273` (computes `testFvs = fv test \\ pvs` and keeps `liveInThisBranch ∪ testFvs` live into the match, while still dropping them after the guard via `drops`).
- Pair deconstructed constructors with newly constructed values of matching allocation byte size in `parcReuseCore` to emit uniqueness-guarded in-place reuse (`if is_unique(y) { reuse = &y } else { decref(y); reuse = NULL }`) — evidence: `src/Backend/C/ParcReuse.hs:244-268`, `:304-319`, and `kklib/include/kklib.h:624-641` (`kk_block_alloc_at`).
- Avoid redundant field writes during in-place reuse via `parcReuseSpecialize`, emitting `conFieldsAssign` only for fields that actually changed compared to the deconstructed pattern — evidence: `src/Backend/C/ParcReuse.hs:92-105` and `src/Backend/C/ParcReuseSpec.hs:25,38-75`.
- Track borrowed vs owned parameters per function (`[ParamInfo]`, `Borrow`/`Own`) in `Core.Borrowed` so callers retain ownership without unnecessary `dup`/`drop` pairs across read-only calls — evidence: `src/Core/Borrowed.hs:49-93`, `src/Backend/C/Parc.hs:89-97`, and `src/Core/CheckFBIP.hs:91-97`.
- Encode single-threaded uniqueness as `refcount == 0`, single-threaded sharing as positive `[1..INT32_MAX]`, and thread-shared atomic refcounts as negative `[RC_STICKY_DROP+1..-1]` (growing downward) with a `~0.5e9`-wide sticky overflow guard band — evidence: `kklib/include/kklib.h:102-148`, `:306-312`, and `kklib/src/refcount.c:98-149`.
- Implement fast-path tail-loop freeing (`scan_fsize == 0`, `1`, or `2` with unboxed head) in `kk_block_fast_drop_free` before falling back to stackless pointer-reversal freeing using `_field_idx` — evidence: `kklib/src/refcount.c:43-94` and `kklib/include/kklib.h:137-138`.
- Verify constant-space in-place execution statically via `fip`/`fbip`/`fip(n)` checking in `Core.CheckFBIP`, rejecting unbudgeted constructor or closure allocations — evidence: `src/Core/CheckFBIP.hs:76-118` and `samples/learn/fip.kk:21-75` (`fip fun rev-acc`, `fbip fun filter-odd`).
- Compile algebraic effects via Generalized Evidence Passing where each handler entry is an existential quadruple `(htag, marker, hnd, evv)` stored in `ctx->evv`, with a fast unboxed single-evidence representation when only one handler is active — evidence: `lib/std/core/hnd.kk:47-75` and `lib/std/core/inline/hnd.h:17-75,104-114`.
- Classify handler clauses via `Core.AnalysisResume` so `ResumeTail` clauses execute directly in-place (`clause-tail1`, `clause-tail-noop1`) without capturing or allocating continuations, and `ResumeNever` clauses unwind directly (`clause-never1`) — evidence: `src/Core/AnalysisResume.hs:34-140` and `lib/std/core/hnd.kk:679-696`.
- Departures/limitations noted in upstream code: `parcReuseCore` explicitly skips reusing boxed values (`nameBoxCon`), `Core.CheckFBIP` emits an internal warning on nested recursive `Let` bindings, and `kk_evv_eq` still drops its arguments instead of borrowing (`TODO:make borrowing`) — evidence: `src/Backend/C/ParcReuse.hs:308-309`, `src/Core/CheckFBIP.hs:134-135`, and `lib/std/core/inline/hnd.h:93`.

## Why

### Zero-based signed 32-bit refcount (`0` = unique, `>0` = local shared, `<0` = atomic/sticky)
- driver: Make the uniqueness check (`kk_block_is_unique`) and single-threaded `dup`/`drop` branch-minimal without paying atomic RMW instructions on thread-local heap objects (`kklib/include/kklib.h:102-116,306-312`, `kklib/src/refcount.c:101-148`).
- alternatives: Standard atomic refcounting starting at `1` (like Rust `Arc`) — worse here because every `dup`/`drop` on single-threaded functional trees pays a `LOCK XADD` / atomic fence even when never shared across threads; or a separate `is_shared` bitfield — worse because it requires masking/extra branches on every RC op instead of a single sign test (`rc < 0` / `rc <= 0`).
- tradeoff: Overflows from `INT32_MAX` enter the negative sticky range (`RC_STUCK`), leaking objects with `>2.1e9` live references rather than wrapping; thread-shared objects also require a one-way promotion pass marking reachable subgraphs negative before crossing threads, plus release/acquire fences on thread-shared drops (`kklib/src/refcount.c:116-148`).
- significance: Unlocks `~0` atomic overhead for thread-local Perceus FBIP while preserving safe multi-core sharing (essential for VURO `PLT-004` + `GPU-001` work-stealing `pure` parallelism).
- level: V (`kklib/include/kklib.h:102-116`, `kklib/src/refcount.c:98-149`)

### Separating `parcCore` (garbage-free RC), `parcReuseCore` (token pairing), and `parcReuseSpecialize` (partial-field update)
- driver: Keep reference-count soundness independent of reuse heuristics and constructor layout specialization (`src/Backend/C/FromCore.hs:91-99`, `src/Backend/C/Parc.hs:10-21`, `src/Backend/C/ParcReuseSpec.hs:10-12`).
- alternatives: Fusing RC insertion, reuse pairing, and field-write elision into one monolithic pass — worse here because liveness flows backward (`Parc.hs:17`), whereas constructor deconstruction-to-allocation matching flows forward from pattern matches into branch bodies (`ParcReuse.hs:288-330`), and specializing `alloc_at` requires inspecting already-paired reuse tokens (`ParcReuseSpec.hs:69-74`).
- tradeoff: Runs three sequential AST/Core traversals in the C backend and requires `ParcReuse` to preserve invariants established by `Parc` (such as scrutinees being variables, `ParcReuse.hs:157-161`).
- significance: Cleanly mirrors VURO's split between `VuroHIR` ownership/RC placement and reuse specialization (`PLT-006`); if `ParcReuse` breaks `Parc`'s drop ordering, a block can be reused before its children are read or dropped.
- level: V (`src/Backend/C/FromCore.hs:91-99`, `src/Backend/C/Parc.hs:17-20`, `src/Backend/C/ParcReuse.hs:157-161`)

### Generalized Evidence Passing with tail-resumptive specialization (`clause-tail1` / `clause-tail-noop1`)
- driver: Compile algebraic effect handlers to plain C/native code with $O(1)$ handler lookup and zero continuation allocation for the dominant case (state, reader, logging, allocator/capability handlers) (`lib/std/core/hnd.kk:20-75,682-696`, `src/Core/AnalysisResume.hs:34-140`).
- alternatives: Dynamic stack walking on every `perform` (like naive delimited control) or universal CPS conversion — worse here because dynamic stack search is $O(\text{stack depth})$ per operation, and universal CPS allocates closures even on pure or tail-resumptive paths.
- tradeoff: Effectful functions require monadic translation (`Core.Monadic`, `Core.MonadicLift`) to check `yielding` after non-tail calls, and non-tail / multi-shot handlers still incur heap-allocated continuation frames (`yield-to` / `yield-extend`).
- significance: Directly governs VURO `PLT-002`, `PLT-005`, `PLT-006`, and `GPU-001`: knowing statically whether a function has empty effect row (`effect(pure)`) eliminates evidence passing and monadic yield checks completely, certifying data-race-free auto-parallelism and GPU offload, while tail-resumptive capability effects (`Alloc`, `IO`, `Error`) compile to direct function calls.
- level: V (`lib/std/core/hnd.kk:20-38,682-696`, `lib/std/core/inline/hnd.h:64-75`)

### Single-evidence fast path inside `kk_evv_t` (`kk_evv_vector_t` vs direct `ev`)
- driver: Avoid allocating and indexing an indirection vector when only a single handler is installed in the dynamic scope (`lib/std/core/inline/hnd.h:23,44-75,104-114`).
- alternatives: Always wrapping evidence in a heap-allocated `kk_evv_vector_t` array — worse here because the common case of 0 or 1 active effects would pay an extra heap allocation on handler install and an extra pointer dereference on every `kk_evv_at(0)` lookup.
- tradeoff: Every `kk_evv_at` / `kk_evv_swap_create1` executes a tag check (`kk_evv_is_vector`) to distinguish a direct single evidence pointer from a multi-handler vector.
- significance: Illustrates how effect runtimes must optimize for small effect rows (0-1 handlers) on hot paths; in VURO, static monomorphization / evidence passing as explicit SSA registers can eliminate even this dynamic tag check for statically resolved handlers.
- level: V (`lib/std/core/inline/hnd.h:23,64-75,104-114`)

### Static `fip`/`fbip` checking (`Core.CheckFBIP`) rather than relying solely on best-effort optimization
- driver: Programmers writing performance-critical persistent/in-place algorithms need a compile-time guarantee that Perceus reuse will actually fire without silent heap allocation or copying (`src/Core/CheckFBIP.hs:76-118`, `samples/learn/fip.kk:21-69`).
- alternatives: Purely best-effort reuse optimization with no static contract — worse here because subtle statement ordering (e.g., `val ys = rev(xs); val n = xs.length` in `samples/learn/fip.kk:57-61`) silently breaks uniqueness and degrades $O(1)$-space in-place mutation into $O(N)$ heap copying.
- tradeoff: Imposes strict syntactic/linearity restrictions on `fip` functions (linear owned params, no closure allocations, callee must also be `fip`), which can be ergonomically restrictive outside core algorithms (`samples/learn/fip.kk:42-45`).
- significance: Aligns directly with VURO's AI-native contract philosophy: mechanical compiler diagnostics (and JSON fix-hints in `PLT-005`) prevent silent allocation regressions in hot loops when an agent reorders uses.
- level: V (`samples/learn/fip.kk:21-69`, `src/Core/CheckFBIP.hs:76-118`)
