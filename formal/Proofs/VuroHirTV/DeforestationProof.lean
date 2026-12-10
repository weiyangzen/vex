import Specs.HirTV.DeforestationSpec

/-! # Soundness Proofs for `VuroHIR` Deforestation Pass (`plt#PLT-013`) -/

namespace VuroHirTV

open Specs.HirTV.DeforestationSpec

private theorem selectIndexed_ge (pred : BodyRow → Bool) (idx : Nat) (rows : List BodyRow) :
    ∀ p ∈ selectIndexed pred idx rows, idx ≤ p.1 := by
  induction rows generalizing idx with
  | nil => intro p hp; cases hp
  | cons r rs ih =>
      intro p hp
      unfold selectIndexed at hp
      split at hp
      · cases hp with
        | head => exact Nat.le_refl _
        | tail _ hmem =>
            have h := ih (idx + 1) p hmem
            omega
      · have h := ih (idx + 1) p hp
        omega

private theorem selectIndexed_nil_fused (pred : BodyRow → Bool) (upd : BodyRow → BodyRow)
    (idx : Nat) (rows : List BodyRow) (h : selectIndexed pred idx rows = []) :
    fusedWhereUpdate pred upd rows = rows := by
  induction rows generalizing idx with
  | nil => rfl
  | cons r rs ih =>
      unfold selectIndexed at h
      cases hp : pred r with
      | true => simp [hp] at h
      | false =>
          simp [hp] at h
          simp [fusedWhereUpdate, hp, ih (idx + 1) h]

private theorem writeback_select_eq_fused (pred : BodyRow → Bool) (upd : BodyRow → BodyRow)
    (idx : Nat) (rows : List BodyRow) :
    writebackLoop idx rows (applySelected upd (selectIndexed pred idx rows)) =
      fusedWhereUpdate pred upd rows := by
  induction rows generalizing idx with
  | nil => rfl
  | cons r rs ih =>
      cases hp : pred r with
      | true =>
          simp only [selectIndexed, hp, ↓reduceIte, applySelected, List.map_cons,
            writebackLoop, beq_self_eq_true, fusedWhereUpdate]
          exact congrArg (upd r :: ·) (ih (idx + 1))
      | false =>
          simp only [selectIndexed, hp, Bool.false_eq_true, ↓reduceIte, fusedWhereUpdate]
          cases hsel : selectIndexed pred (idx + 1) rs with
          | nil =>
              simp only [applySelected, List.map_nil, writebackLoop]
              exact congrArg (r :: ·) (selectIndexed_nil_fused pred upd (idx + 1) rs hsel).symm
          | cons p rest =>
              have hge : idx + 1 ≤ p.1 :=
                selectIndexed_ge pred (idx + 1) rs p (by rw [hsel]; exact List.Mem.head _)
              have hne : (idx == p.1) = false := beq_false_of_ne (by omega)
              simp only [applySelected, List.map_cons, writebackLoop, hne, Bool.false_eq_true, ↓reduceIte]
              have hih := ih (idx + 1)
              rw [hsel] at hih
              exact congrArg (r :: ·) hih

/-- Single-pass `fusedWhereUpdate` is extensionally identical to 3-pass `unfusedWhereUpdate`. -/
theorem fused_where_update_equiv : FusedWhereUpdateEquivSpec := by
  intro pred upd rows
  exact (writeback_select_eq_fused pred upd 0 rows).symm

/-- `fusedWhereUpdate` preserves the exact number of rows. -/
theorem fused_where_update_length : FusedWhereUpdateLengthSpec := by
  intro pred upd rows
  induction rows with
  | nil => rfl
  | cons r rs ih => simp [fusedWhereUpdate, ih]

/-- Matching rows receive `upd r` at their exact index under `fusedWhereUpdate`. -/
theorem fused_where_update_matched_applied : FusedWhereUpdateMatchedSpec := by
  intro pred upd rows
  induction rows with
  | nil => intro i r hget; simp at hget
  | cons hd tl ih =>
      intro i r hget hpred
      cases i with
      | zero =>
          simp at hget
          subst hget
          simp [fusedWhereUpdate, hpred]
      | succ i' =>
          simp only [List.getElem?_cons_succ] at hget
          simp only [fusedWhereUpdate, List.getElem?_cons_succ]
          exact ih i' r hget hpred

/-- Non-matching rows remain untouched at their original index under `fusedWhereUpdate`. -/
theorem fused_where_update_unmatched_preserved : FusedWhereUpdateUnmatchedSpec := by
  intro pred upd rows
  induction rows with
  | nil => intro i r hget; simp at hget
  | cons hd tl ih =>
      intro i r hget hpred
      cases i with
      | zero =>
          simp at hget
          subst hget
          simp [fusedWhereUpdate, hpred]
      | succ i' =>
          simp only [List.getElem?_cons_succ] at hget
          simp only [fusedWhereUpdate, List.getElem?_cons_succ]
          exact ih i' r hget hpred

private theorem fusedWhereMapSumLoop_eq (pred : BodyRow → Bool) (proj : BodyRow → Int)
    (acc : Int) (rows : List BodyRow) :
    fusedWhereMapSumLoop pred proj acc rows = ((rows.filter pred).map proj).foldl (· + ·) acc := by
  induction rows generalizing acc with
  | nil => rfl
  | cons r rs ih =>
      cases hp : pred r with
      | true => simp [fusedWhereMapSumLoop, hp, ih]
      | false => simp [fusedWhereMapSumLoop, hp, ih]

/-- Single-pass zero-allocation `fusedWhereMapSum` equals `unfusedWhereMapSum`. -/
theorem fused_where_map_sum_equiv : FusedWhereMapSumEquivSpec := by
  intro pred proj rows
  exact fusedWhereMapSumLoop_eq pred proj 0 rows

private theorem fusedWhereMapSumLoop_add (pred : BodyRow → Bool) (proj : BodyRow → Int)
    (a b : Int) (rows : List BodyRow) :
    fusedWhereMapSumLoop pred proj (a + b) rows = a + fusedWhereMapSumLoop pred proj b rows := by
  induction rows generalizing b with
  | nil => rfl
  | cons r rs ih =>
      cases hp : pred r with
      | true =>
          simp only [fusedWhereMapSumLoop, hp, ↓reduceIte, Int.add_assoc]
          exact ih (b + proj r)
      | false =>
          simp only [fusedWhereMapSumLoop, hp, Bool.false_eq_true, ↓reduceIte]
          exact ih b

private theorem fusedWhereMapSumLoop_append (pred : BodyRow → Bool) (proj : BodyRow → Int)
    (acc : Int) (xs ys : List BodyRow) :
    fusedWhereMapSumLoop pred proj acc (xs ++ ys) =
      fusedWhereMapSumLoop pred proj (fusedWhereMapSumLoop pred proj acc xs) ys := by
  induction xs generalizing acc with
  | nil => rfl
  | cons r rs ih =>
      cases hp : pred r with
      | true => simp [fusedWhereMapSumLoop, hp, ih]
      | false => simp [fusedWhereMapSumLoop, hp, ih]

/-- `fusedWhereMapSum` distributes additively over list concatenation. -/
theorem fused_where_map_sum_append : FusedWhereMapSumAppendSpec := by
  intro pred proj xs ys
  unfold fusedWhereMapSum
  rw [fusedWhereMapSumLoop_append]
  have hadd := fusedWhereMapSumLoop_add pred proj (fusedWhereMapSumLoop pred proj 0 xs) 0 ys
  simp only [Int.add_zero] at hadd
  exact hadd

private theorem fusedUpdateThenSumLoop_eq (pred : BodyRow → Bool) (upd : BodyRow → BodyRow)
    (proj : BodyRow → Int) (hinv : ∀ r : BodyRow, pred (upd r) = pred r)
    (acc : Int) (rows : List BodyRow) :
    fusedUpdateThenSumLoop pred upd proj acc rows =
      (fusedWhereUpdate pred upd rows,
       fusedWhereMapSumLoop pred proj acc (fusedWhereUpdate pred upd rows)) := by
  induction rows generalizing acc with
  | nil => rfl
  | cons r rs ih =>
      cases hp : pred r with
      | true =>
          have hp' : pred (upd r) = true := by rw [hinv r, hp]
          simp [fusedUpdateThenSumLoop, fusedWhereUpdate, fusedWhereMapSumLoop,
                hp, hp', ih (acc + proj (upd r))]
      | false =>
          simp [fusedUpdateThenSumLoop, fusedWhereUpdate, fusedWhereMapSumLoop,
                hp, ih acc]

/-- Adjacent single-loop `.where(p).update(u)` + `.where(p).map(m).sum()` fusion is exact
    whenever `u` preserves `p`. -/
theorem fused_update_then_sum_equiv : FusedUpdateThenSumEquivSpec := by
  intro pred upd proj rows hinv
  unfold fusedUpdateThenSum unfusedUpdateThenSum
  dsimp only
  rw [fusedUpdateThenSumLoop_eq pred upd proj hinv 0 rows]
  rw [← fused_where_update_equiv pred upd rows]
  rw [← fused_where_map_sum_equiv pred proj (fusedWhereUpdate pred upd rows)]
  rfl

/-- Concrete physics step `stepBody` leaves `massPred` invariant for all rows. -/
theorem mass_pred_step_body_invariant : MassPredStepBodyInvariantSpec := by
  intro _ _ _
  rfl

/-- Acceptance by `checkDeforestationWitness` guarantees all deforestation invariants and equivalences. -/
theorem deforestation_checker_sound : DeforestationCheckerSoundSpec := by
  intro w hchk
  unfold checkDeforestationWitness at hchk
  simp only [Bool.and_eq_true] at hchk
  have hflags := hchk.1.1.1.1
  have hexp := hchk.2
  refine ⟨hflags.1.1, hflags.1.2, hflags.2,
    fused_where_update_equiv (massPred w.predMinMass) (stepBody w.dtScaled) w.rows,
    fused_where_map_sum_equiv (massPred w.predMinMass) projX w.rows,
    fused_update_then_sum_equiv (massPred w.predMinMass) (stepBody w.dtScaled) projX w.rows
      (mass_pred_step_body_invariant w.predMinMass w.dtScaled), ?_⟩
  intro s hs
  rw [hs] at hexp
  exact eq_of_beq hexp

/-- Master soundness theorem for the `VuroHIR` Deforestation pass. -/
theorem deforestation_soundness : DeforestationSpec :=
  ⟨fused_where_update_equiv,
   fused_where_update_length,
   fused_where_update_matched_applied,
   fused_where_update_unmatched_preserved,
   fused_where_map_sum_equiv,
   fused_where_map_sum_append,
   fused_update_then_sum_equiv,
   mass_pred_step_body_invariant,
   deforestation_checker_sound⟩

end VuroHirTV
