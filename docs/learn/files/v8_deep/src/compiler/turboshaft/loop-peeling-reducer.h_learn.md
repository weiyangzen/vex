# `src/compiler/turboshaft/loop-peeling-reducer.h` — Learn Note (`depth=why`)

- **Upstream**: `https://github.com/v8/v8` @ `b280bda3e54ee506b401232b0e874aa23267fe8c` (`195` LOC)
- **Governs VURO**: `M-004`, `PLT-006` (`VuroHIR`), `PLT-008` (Lean 4 loop invariants), `PLT-009` (cooperative `StackGuard` watchdog), `GPU-002` (SIMD prologue/epilogue peeling)

## What

`LoopPeelingReducer<Next>` extracts ("peels") the first iteration of innermost Turboshaft loops during a single `CopyingPhase` traversal (`src/compiler/turboshaft/loop-peeling-reducer.h:34-39`). By emitting an acyclic copy of the loop body ahead of the steady-state loop, it exposes loop-invariant guards—Smi checks, hidden-class/type checks, bounds checks, and invariant heap loads—so downstream reducers in the same or subsequent phases (GVN, `LateLoadElimination`, `BranchElimination`) can hoist and eliminate them from the hot loop body.

- **Entry points & state machine**: Drives a 3-state machine `PeelingStatus { kNotPeeling, kEmittingPeeledLoop, kEmittingUnpeeledBody }` (`:106-110`) guarded by `ScopedModification`, intercepting `REDUCE_INPUT_GRAPH(Goto)`, `REDUCE_INPUT_GRAPH(JSStackCheck)`, `REDUCE_INPUT_GRAPH(WasmStackCheck)`, and `REDUCE_INPUT_GRAPH(Phi)`.
- **Dependencies**: Pre-computes loop nests and operation counts via `LoopFinder` (`:184-185`), clones block subgraphs via `CopyingPhaseImpl::CloneSubGraph`, checks `VariableReducer` capacity via `CanCreateNVariables`, and statically forbids co-residing with `LoopUnrollingReducer` (`:43-48`).
- **Risks**: Any mismatch in backedge rewiring, peeled-exit SSA dominance, or `PendingLoopPhi` wiring silently breaks SSA dominance at loop exits (as seen in V8's sibling Turbolev loop-peeling fix at commit `b280bda3e54e`), while unbounded peeling explodes CFG size and `SnapshotTable` variable slots.

## How

- Trigger peeling only on non-backedge forward jumps to an eligible loop header (`dst->IsLoop() && !gto.is_backedge && CanPeelLoop(dst)`), and suppress the backedge during `kEmittingPeeledLoop` (`dst == current_loop_header_`) unconditionally—placing `ShouldSkipOptimizationStep()` after the eligibility check rather than at function entry because backedge elision is mandatory lowering once peeling starts — evidence: `src/compiler/turboshaft/loop-peeling-reducer.h:50-68`
- Gate eligibility in `CanPeelLoop` strictly to innermost, size-bounded loops (`!IsPeeling()`, `!info.has_inner_loops`, `info.op_count <= kMaxSizeForPeeling` with `kMaxSizeForPeeling = 1000`) and verify variable-table headroom (`CanCreateNVariables(info.op_count * kNumberOfLoopCopies)` where `kNumberOfLoopCopies = 2`) before cloning — evidence: `src/compiler/turboshaft/loop-peeling-reducer.h:105,119-125,153-169`
- Emit the peeled iteration with `CloneSubGraph(loop_body, /*keep_loop_kinds*/ false)` (converting the peeled header to a `kMerge` block and marking cloned blocks in `blocks_needing_variables_` for automatic exit-merge Phi synthesis), short-circuit if `__ generating_unreachable_operations()` proves iteration 2 cannot execute, and otherwise switch to `kEmittingUnpeeledBody` and call `CloneSubGraph(loop_body, /*keep_loop_kinds*/ true, /*is_loop_after_peeling*/ true)` — evidence: `src/compiler/turboshaft/loop-peeling-reducer.h:112-151` and `src/compiler/turboshaft/copying-phase.h:417-467`
- Rewire loop-header `PhiOp`s in `REDUCE_INPUT_GRAPH(Phi)` when `IsEmittingUnpeeledBody() && __ current_input_block() == current_loop_header_` by emitting `PendingLoopPhi(__ MapToNewGraph(phi.back_edge()), phi.rep)` so the unpeeled loop's entry value comes from the peeled iteration's backedge rather than the pre-header — evidence: `src/compiler/turboshaft/loop-peeling-reducer.h:92-102`
- Eliminate `JSStackCheckOp` and `WasmStackCheckOp` during `kEmittingPeeledLoop` (returning `V<None>::Invalid()`) while leaving them intact in `kEmittingUnpeeledBody`, avoiding redundant prologue interrupt checks on the acyclic first iteration — evidence: `src/compiler/turboshaft/loop-peeling-reducer.h:70-90`
- Forbid combining `LoopPeelingReducer` and `LoopUnrollingReducer` in the same `CopyingPhase` reducer stack at compile time via `static_assert(!reducer_list_contains<ReducerList, LoopUnrollingReducer>::value)` under Clang — evidence: `src/compiler/turboshaft/loop-peeling-reducer.h:43-48`

## Why

### Innermost-Only Peeling with `kMaxSizeForPeeling = 1000` and Variable-Budget Pre-Check
- driver: Bounding compile-time code growth, `OperationBuffer` memory footprint, and `VariableReducer` `SnapshotTable` capacity during JIT optimization.
- alternatives: Peeling outer loops or peeling unconditionally regardless of loop body size — worse: cloning outer loops duplicates nested inner loops (multiplying CFG complexity and invalidating inner loop-header assumptions during a single pass), and oversized loops can exhaust `VariableReducer` slots or blow up instruction cache footprint.
- tradeoff: Outer-loop invariant checks around tight inner loops are not peeled by this reducer, and large innermost loops (`> 1000` ops) retain checks on every iteration.
- significance: Establishes explicit size and SSA-variable budget caps as a mandatory guardrail for `VuroHIR` (`PLT-006`) loop transforms so AI-generated or fused kernels cannot trigger compile-time blowups on `W8`.
- level: V (`src/compiler/turboshaft/loop-peeling-reducer.h:105,119-125,153-169`)

### Rewiring Header Phis via `PendingLoopPhi(MapToNewGraph(phi.back_edge()))` and `CloneSubGraph` Exit Variables
- driver: Preserving strict SSA dominance across both the unpeeled loop entry and all shared exit blocks reachable from either the peeled iteration or the unpeeled loop.
- alternatives: Manually patching every downstream exit block's uses after cloning, or leaving header Phis wired to the original pre-header operand — worse: manual post-hoc use rewriting is impossible in Turboshaft's append-only single-pass `OperationBuffer` (no mutable use-def lists), and stale pre-header Phi inputs miscompile iteration 2 with iteration 0 values.
- tradeoff: Requires `VariableReducer` on the phase stack (`blocks_needing_variables_`) to reconstruct SSA Phis on exit merges on demand, consuming up to `2 * op_count` variable slots.
- significance: Shows why single-pass CFG cloning needs first-class SSA-repair mechanics; omitting exit-merge repair causes subtle dominance crashes (such as Turbolev's `backedge_known_node_aspects_` bug fixed at commit `b280bda3e54e`).
- level: V (`src/compiler/turboshaft/loop-peeling-reducer.h:92-102,119-150`, `src/compiler/turboshaft/copying-phase.h:434-466`)

### Removing `JSStackCheck` / `WasmStackCheck` Only in the Peeled Iteration
- driver: Reducing dynamic check overhead for short 1-trip loops and loop prologues without compromising preemptive interrupt/termination responsiveness.
- alternatives: Keeping stack checks in both the peeled and unpeeled copies, or hoisting the stack check out of the unpeeled body — worse: checking in the peeled iteration wastes a load+branch on every 0/1-iteration loop, while removing the check from the unpeeled body allows infinite loops to hang the isolate without polling `StackGuard`.
- tradeoff: Adds two opcode-specific `REDUCE_INPUT_GRAPH` overrides coupled to JS and Wasm stack-check ops.
- significance: Directly informs VURO's cooperative `StackGuard` loop watchdog (`PLT-009`): an acyclic peeled prologue or SIMD scalar epilogue may safely omit the watchdog poll **iff** every remaining CFG cycle retains a dominating poll.
- level: V (`src/compiler/turboshaft/loop-peeling-reducer.h:70-90`)

### Compile-Time Mutual Exclusion Between `LoopPeelingReducer` and `LoopUnrollingReducer`
- driver: Avoiding conflicting CFG-cloning state machines (`CloneSubGraph`, backedge suppression, and `PendingLoopPhi` rewiring) colliding on the same input loop header within one `CopyingPhase`.
- alternatives: Allowing both reducers in the same phase stack with runtime coordination flags — worse: both reducers intercept `GotoOp` and `PhiOp` for the same input blocks and mutate `block_mapping_`, making interactions brittle and hard to verify.
- tradeoff: Requires separate pipeline phases when both peeling and unrolling are desired on a function.
- significance: Guides `VuroHIR` (`PLT-006`) pass-pipeline composition: keep CFG-topology cloning passes (peeling, unrolling, vector-tail splitting) mutually exclusive per pass and verify SSA dominance at each pass boundary.
- level: V (`src/compiler/turboshaft/loop-peeling-reducer.h:43-48`)

## VURO Gap & Lean 4 Obligations

1. **Peeled-Iteration & SIMD-Epilogue Dominance Repair (`PLT-006`, `GPU-002`)**: `VuroHIR` (`platform/hir/src/fusion.rs`, `parallel.rs`) and MLIR vector lowering (`GPU-002`) peel first iterations (to hoist bounds/Perceus uniqueness checks) and scalar tail epilogues (for AVX-512/NEON vectorization). VURO must enforce mechanical post-pass SSA dominance validation and explicit exit-merge Phi insertion whenever a peeled prologue or scalar epilogue shares a continuation block with the main loop.
2. **Unreachable-Second-Iteration Pruning (`PLT-006`)**: Mirroring `__ generating_unreachable_operations()` (`:138-143`), `VuroHIR` loop peeling must short-circuit and drop the unpeeled loop cleanly when constant/contract propagation proves the first iteration always exits, preventing orphaned `PendingLoopPhi`s or dead loop headers.
3. **Cooperative `StackGuard` Watchdog Preservation (`PLT-009`)**: Watchdog polls may be stripped from acyclic peeled iterations and bounded SIMD epilogues, but `VuroHIR` must guarantee that every backedge in the unpeeled loop retains a live `StackGuard` check so untrusted/sandboxed workloads cannot spin past quota.
4. **Bounded Code-Growth & Pass Mutual Exclusion (`PLT-006`, `W8`)**: Enforce explicit `op_count` and SSA-variable caps on loop peeling/unrolling and disallow simultaneous CFG-cloning transforms in a single pass.
5. **Lean 4 Obligations (`formal/Specs/Models/VuroCoreSem.lean` in `PLT-008`)**:
   - `loop_peel_dominance_and_phi`: Prove that splitting loop $L(H)$ into acyclic $L_{\text{peel}}$ and loop $L_{\text{body}}$ preserves SSA dominance (`∀ use ∈ Exit, dom(Phi_exit, use)`) and binds `Phi_body.init = backedge_val(L_peel)`.
   - `loop_peel_trace_equiv`: Prove observational trace equivalence between $L$ and $L_{\text{peel}} \cdot L_{\text{body}}$, including early-exit termination when $L_{\text{body}}$ is unreachable.
   - `stackguard_cycle_invariant`: Prove that omitting `StackGuard` in acyclic $L_{\text{peel}}$ preserves finite step bound $B$ between consecutive watchdog polls on every infinite path through the CFG.
