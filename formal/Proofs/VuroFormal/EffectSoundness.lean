import Specs.EffectSoundness

/-!
# Proofs of VURO Effect Lattice & Pure Non-Interference
-/

namespace VuroFormal

open Specs.EffectSoundness

theorem effect_le_refl : EffectLeReflSpec := by
  intro e
  exact Nat.le_refl e.rank

theorem effect_le_trans : EffectLeTransSpec := by
  intro e₁ e₂ e₃ h12 h23
  exact Nat.le_trans h12 h23

theorem effect_le_antisym : EffectLeAntisymSpec := by
  intro e₁ e₂
  cases e₁ <;> cases e₂ <;> simp [Effect.le, Effect.rank]

theorem pure_calls_only_pure : PureCallsOnlyPureSpec := by
  intro e
  cases e <;> simp [Effect.le, Effect.rank]

theorem effect_join_lub : EffectJoinLubSpec := by
  intro e₁ e₂ u
  cases e₁ <;> cases e₂ <;> cases u <;> simp [Effect.le, Effect.rank, Effect.join]

theorem pure_frame_preservation : PureFramePreservationSpec := by
  intro op s a hnot
  exact op.preserves_outside s a hnot

theorem pure_disjoint_commute : PureDisjointCommuteSpec := by
  intro op₁ op₂ s ⟨hww, hwr, hrw⟩
  funext a
  simp only [run]
  by_cases h1 : op₁.writes a
  · have h2 : ¬ op₂.writes a := fun hw2 => hww a ⟨h1, hw2⟩
    rw [op₂.preserves_outside (op₁.step s) a h2]
    symm
    apply op₁.depends_only_on_footprint (op₂.step s) s _ a h1
    intro x hx
    cases hx with
    | inl hr1 =>
        exact op₂.preserves_outside s x (fun hw2 => hrw x ⟨hw2, hr1⟩)
    | inr hw1 =>
        exact op₂.preserves_outside s x (fun hw2 => hww x ⟨hw1, hw2⟩)
  · by_cases h2 : op₂.writes a
    · rw [op₁.preserves_outside (op₂.step s) a h1]
      apply op₂.depends_only_on_footprint (op₁.step s) s _ a h2
      intro x hx
      cases hx with
      | inl hr2 =>
          exact op₁.preserves_outside s x (fun hw1 => hwr x ⟨hw1, hr2⟩)
      | inr hw2 =>
          exact op₁.preserves_outside s x (fun hw1 => hww x ⟨hw1, hw2⟩)
    · rw [op₂.preserves_outside (op₁.step s) a h2]
      rw [op₁.preserves_outside s a h1]
      rw [op₁.preserves_outside (op₂.step s) a h1]
      rw [op₂.preserves_outside s a h2]

private theorem evalExpr_footprint :
    ∀ (e : PureExpr) (s₁ s₂ : Store),
      (∀ a : Addr, exprReads e a → s₁ a = s₂ a) →
      evalExpr s₁ e = evalExpr s₂ e
  | .const _, _, _, _ => rfl
  | .load addr, s₁, s₂, h => h addr rfl
  | .add e₁ e₂, s₁, s₂, h => by
      simp only [evalExpr]
      rw [evalExpr_footprint e₁ s₁ s₂ (fun a ha => h a (Or.inl ha))]
      rw [evalExpr_footprint e₂ s₁ s₂ (fun a ha => h a (Or.inr ha))]
  | .sub e₁ e₂, s₁, s₂, h => by
      simp only [evalExpr]
      rw [evalExpr_footprint e₁ s₁ s₂ (fun a ha => h a (Or.inl ha))]
      rw [evalExpr_footprint e₂ s₁ s₂ (fun a ha => h a (Or.inr ha))]
  | .mul e₁ e₂, s₁, s₂, h => by
      simp only [evalExpr]
      rw [evalExpr_footprint e₁ s₁ s₂ (fun a ha => h a (Or.inl ha))]
      rw [evalExpr_footprint e₂ s₁ s₂ (fun a ha => h a (Or.inr ha))]

theorem pure_stmt_frame_preservation : PureStmtFramePreservationSpec := by
  intro st
  induction st with
  | nop =>
      intro s a _
      rfl
  | write dst rhs =>
      intro s a hnot
      simp only [evalStmt, storeUpdate, stmtWrites] at *
      simp [hnot]
  | seq st₁ st₂ ih₁ ih₂ =>
      intro s a hnot
      have h1 : ¬ stmtWrites st₁ a := fun hw => hnot (Or.inl hw)
      have h2 : ¬ stmtWrites st₂ a := fun hw => hnot (Or.inr hw)
      simp only [evalStmt]
      rw [ih₂ (evalStmt st₁ s) a h2]
      exact ih₁ s a h1
  | branch cond t f iht ihf =>
      intro s a hnot
      have ht : ¬ stmtWrites t a := fun hw => hnot (Or.inl hw)
      have hf : ¬ stmtWrites f a := fun hw => hnot (Or.inr hw)
      simp only [evalStmt]
      split
      · exact iht s a ht
      · exact ihf s a hf

private theorem evalStmt_footprint :
    ∀ (st : PureStmt) (s₁ s₂ : Store),
      (∀ a : Addr, (stmtReads st a ∨ stmtWrites st a) → s₁ a = s₂ a) →
      ∀ (w : Addr), stmtWrites st w → evalStmt st s₁ w = evalStmt st s₂ w
  | .nop, _, _, _, _, hw => False.elim hw
  | .write dst rhs, s₁, s₂, h, w, hw => by
      simp only [stmtWrites] at hw
      subst hw
      simp only [evalStmt, storeUpdate, ↓reduceIte]
      exact evalExpr_footprint rhs s₁ s₂ (fun a ha => h a (Or.inl ha))
  | .seq st₁ st₂, s₁, s₂, h, w, hw => by
      have hagree1 : ∀ a, (stmtReads st₁ a ∨ stmtWrites st₁ a) → s₁ a = s₂ a := by
        intro a ha
        cases ha with
        | inl hr => exact h a (Or.inl (Or.inl hr))
        | inr hw1 => exact h a (Or.inr (Or.inl hw1))
      have hagree2 : ∀ a, (stmtReads st₂ a ∨ stmtWrites st₂ a) →
          evalStmt st₁ s₁ a = evalStmt st₁ s₂ a := by
        intro a ha
        by_cases hw1 : stmtWrites st₁ a
        · exact evalStmt_footprint st₁ s₁ s₂ hagree1 a hw1
        · rw [pure_stmt_frame_preservation st₁ s₁ a hw1]
          rw [pure_stmt_frame_preservation st₁ s₂ a hw1]
          cases ha with
          | inl hr2 => exact h a (Or.inl (Or.inr hr2))
          | inr hw2 => exact h a (Or.inr (Or.inr hw2))
      simp only [evalStmt]
      by_cases hw2 : stmtWrites st₂ w
      · exact evalStmt_footprint st₂ (evalStmt st₁ s₁) (evalStmt st₁ s₂) hagree2 w hw2
      · have hw1 : stmtWrites st₁ w := by
          cases hw with
          | inl h1 => exact h1
          | inr h2 => exact False.elim (hw2 h2)
        rw [pure_stmt_frame_preservation st₂ (evalStmt st₁ s₁) w hw2]
        rw [pure_stmt_frame_preservation st₂ (evalStmt st₁ s₂) w hw2]
        exact evalStmt_footprint st₁ s₁ s₂ hagree1 w hw1
  | .branch cond t f, s₁, s₂, h, w, hw => by
      have hcond : evalExpr s₁ cond = evalExpr s₂ cond :=
        evalExpr_footprint cond s₁ s₂ (fun a ha => h a (Or.inl (Or.inl ha)))
      simp only [evalStmt, hcond]
      split
      · by_cases hwt : stmtWrites t w
        · apply evalStmt_footprint t s₁ s₂ _ w hwt
          intro a ha
          cases ha with
          | inl hr => exact h a (Or.inl (Or.inr (Or.inl hr)))
          | inr hwa => exact h a (Or.inr (Or.inl hwa))
        · rw [pure_stmt_frame_preservation t s₁ w hwt]
          rw [pure_stmt_frame_preservation t s₂ w hwt]
          exact h w (Or.inr hw)
      · by_cases hwf : stmtWrites f w
        · apply evalStmt_footprint f s₁ s₂ _ w hwf
          intro a ha
          cases ha with
          | inl hr => exact h a (Or.inl (Or.inr (Or.inr hr)))
          | inr hwa => exact h a (Or.inr (Or.inr hwa))
        · rw [pure_stmt_frame_preservation f s₁ w hwf]
          rw [pure_stmt_frame_preservation f s₂ w hwf]
          exact h w (Or.inr hw)

/-- Compile any concrete VURO pure statement AST into a verified `PureOp`. -/
def compilePureStmt (st : PureStmt) : PureOp where
  reads := stmtReads st
  writes := stmtWrites st
  step := evalStmt st
  preserves_outside := pure_stmt_frame_preservation st
  depends_only_on_footprint := evalStmt_footprint st

theorem pure_stmt_disjoint_commute : PureStmtDisjointCommuteSpec := by
  intro st₁ st₂ s hww hwr hrw
  exact pure_disjoint_commute (compilePureStmt st₁) (compilePureStmt st₂) s ⟨hww, hwr, hrw⟩

theorem effect_soundness : EffectSoundnessSpec :=
  ⟨effect_le_refl,
   effect_le_trans,
   effect_le_antisym,
   pure_calls_only_pure,
   effect_join_lub,
   pure_frame_preservation,
   pure_stmt_frame_preservation,
   pure_disjoint_commute,
   pure_stmt_disjoint_commute⟩

end VuroFormal
