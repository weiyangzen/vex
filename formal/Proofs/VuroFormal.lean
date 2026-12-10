import Specs.EffectSoundness
import Specs.HandleSafety
import VuroFormal.EffectSoundness
import VuroFormal.HandleSafety

/-!
# VURO Core Formal Soundness Theorem

Top-level certification target `VuroFormal.core_soundness` audited by
`verify_lean.py oracle lean:VuroFormal.core_soundness --project formal --spec-dir Specs`.

Conjoins:
1. `Specs.EffectSoundness.EffectSoundnessSpec`:
   - `pure <= io <= async` lattice soundness (`effect_le_refl`, `effect_le_trans`,
     `effect_le_antisym`, `pure_calls_only_pure`, `effect_join_lub`)
   - Frame preservation for abstract `PureOp` and concrete `PureStmt` ASTs
   - Disjoint commutativity (`pure_disjoint_commute` & `pure_stmt_disjoint_commute`)
2. `Specs.HandleSafety.HandleSafetySpec`:
   - Zero Use-After-Free (`free_invalidates_handle`)
   - Zero ABA on exact same-slot reuse (`realloc_rejects_stale_handle`),
     automatic freelist reuse (`alloc_after_free_rejects_stale_handle`), and
     arbitrary operation traces (`aba_permanent_immunity`)
   - Non-interference on unrelated slots (`free_preserves_other_handles`,
     `alloc_preserves_live_handles`)
-/

namespace VuroFormal

/--
Master formal soundness theorem for VURO v1 core semantics:
effect-disjoint pure computations commute identically, and generational
`Pool<T>` / `Handle<T>` operations guarantee UAF and ABA immunity without tracing GC.
-/
theorem core_soundness :
    Specs.EffectSoundness.EffectSoundnessSpec ∧
    Specs.HandleSafety.HandleSafetySpec :=
  ⟨effect_soundness, handle_safety⟩

end VuroFormal
