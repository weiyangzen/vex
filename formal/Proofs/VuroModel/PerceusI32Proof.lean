import Specs.Models.PerceusI32Model

/-! # Soundness Proofs for `PerceusI32Model` (Gap G12) -/

namespace VuroModel
open Specs.Models.PerceusI32Model

private theorem int32_min_toInt : INT32_MIN.toInt = -2147483648 := rfl
private theorem int32_max_toInt : INT32_MAX.toInt = 2147483647 := rfl
private theorem min_lt_zero : INT32_MIN < 0 := by decide

private theorem int32_bounds (x : Int32) : -2147483648 ≤ x.toInt ∧ x.toInt ≤ 2147483647 := by
  have h1 := x.le_toInt; have h2 := x.toInt_le
  rw [Int32.toInt_maxValue] at h2; omega

private theorem bmod_id (z : Int) (hlo : -2147483648 ≤ z) (hhi : z ≤ 2147483647) :
    z.bmod (2 ^ 32) = z := by
  simp only [Int.bmod]; split <;> omega

private theorem unique_iff (obj : RcObject) : rcClass obj = .unique ↔ obj.alive = true ∧ obj.rc = 0 := by
  unfold rcClass
  cases halive : obj.alive with
  | false => simp
  | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases h0 : obj.rc = 0
      · simp [h0]
      · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte, h0, and_false, iff_false]
        split; · decide
        · split <;> decide

theorem drop_reuse_only_unique : DropReuseOnlyUniqueSpec := by
  intro obj; rw [unique_iff]; unfold step
  cases halive : obj.alive with
  | false => simp
  | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_and]
      by_cases h0 : obj.rc = 0
      · simp [h0]
      · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte, h0, iff_false]
        split; · simp
        · split; · simp
          · split <;> simp

theorem write_unique_only_unique : WriteUniqueOnlyUniqueSpec := by
  intro obj; rw [unique_iff]; unfold step
  cases halive : obj.alive with
  | false => simp
  | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_and]
      by_cases h0 : obj.rc = 0
      · simp [h0]
      · simp [beq_false_of_ne h0, h0]

private theorem sticky_char (obj : RcObject) (h : rcClass obj = .sticky) :
    obj.alive = true ∧ obj.rc = INT32_MIN := by
  unfold rcClass at h
  cases halive : obj.alive with
  | false => simp [halive] at h
  | true =>
      simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      by_cases h0 : obj.rc = 0
      · simp [h0] at h
      · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte] at h
        by_cases hgt : obj.rc > 0
        · simp [hgt] at h
        · simp only [hgt, ↓reduceIte] at h
          by_cases hmin : obj.rc = INT32_MIN
          · exact ⟨rfl, hmin⟩
          · simp [beq_false_of_ne hmin] at h

private theorem sticky_step_fixed (obj : RcObject) (op : PerceusOp)
    (halive : obj.alive = true) (hrc : obj.rc = INT32_MIN) : (step obj op).obj = obj := by
  unfold step
  have h0 : (INT32_MIN == 0) = false := by decide
  have hgt : ¬ (INT32_MIN > 0) := by decide
  cases op <;> simp [halive, hrc, h0, hgt]

theorem sticky_immortal : StickyImmortalSpec := by
  intro obj ops hsticky
  have ⟨halive, hrc⟩ := sticky_char obj hsticky
  suffices ∀ xs : List PerceusOp, runOps obj xs = obj by
    have hEq := this ops; exact ⟨hEq, by rw [hEq]; exact halive, by rw [hEq]; exact hrc⟩
  intro xs; induction xs with
  | nil => rfl
  | cons op _ ih => simp only [runOps, sticky_step_fixed obj op halive hrc, ih]

private theorem atomic_add1_lt_zero (rc : Int32) (hneg : rc < 0) (hm1 : rc ≠ -1) : rc + 1 < 0 := by
  have ⟨hlo, hhi⟩ := int32_bounds rc
  have hnegInt := Int32.lt_iff_toInt_lt.mp hneg
  have hm1Ne : rc.toInt ≠ -1 := fun hEq => hm1 (Int32.toInt_inj.mp (by have : (-1 : Int32).toInt = -1 := rfl; omega))
  rw [Int32.lt_iff_toInt_lt, Int32.toInt_add]
  have h1 : (1 : Int32).toInt = 1 := rfl; have hz : (0 : Int32).toInt = 0 := rfl
  rw [bmod_id (rc.toInt + (1 : Int32).toInt) (by omega) (by omega)]; omega

private theorem atomic_step_preserves (obj : RcObject) (op : PerceusOp)
    (halive : obj.alive = true) (hneg : obj.rc < 0) :
    (step obj op).obj.alive = false ∨ (step obj op).obj.rc < 0 := by
  have ⟨hlo, hhi⟩ := int32_bounds obj.rc
  have hnegInt := Int32.lt_iff_toInt_lt.mp hneg
  have hb0 : (obj.rc == 0) = false := beq_false_of_ne fun h => by rw [h] at hnegInt; simp at hnegInt
  have hnotge : ¬ (obj.rc ≥ 0) := fun h => by have := Int32.le_iff_toInt_le.mp h; have : (0 : Int32).toInt = 0 := rfl; omega
  have hnotgt : ¬ (obj.rc > 0) := fun h => by have := Int32.lt_iff_toInt_lt.mp h; have : (0 : Int32).toInt = 0 := rfl; omega
  cases op with
  | dup =>
      unfold step; simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnotge]
      by_cases hmin : obj.rc = INT32_MIN
      · simp [hmin, min_lt_zero]
      · simp only [beq_false_of_ne hmin, Bool.false_eq_true, ↓reduceIte]
        by_cases hnext : obj.rc - 1 = INT32_MIN
        · simp [hnext, min_lt_zero]
        · simp only [beq_false_of_ne hnext, Bool.false_eq_true, ↓reduceIte]; right
          have hminNe : obj.rc.toInt ≠ -2147483648 := fun hEq => hmin (Int32.toInt_inj.mp (by rw [int32_min_toInt]; exact hEq))
          rw [Int32.lt_iff_toInt_lt, Int32.toInt_sub]
          have h1 : (1 : Int32).toInt = 1 := rfl; have hz : (0 : Int32).toInt = 0 := rfl
          rw [bmod_id (obj.rc.toInt - (1 : Int32).toInt) (by omega) (by omega)]; omega
  | drop | dropReuse =>
      unfold step; simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hb0, hnotgt]
      by_cases hmin : obj.rc = INT32_MIN
      · simp [hmin, min_lt_zero]
      · simp only [beq_false_of_ne hmin, Bool.false_eq_true, ↓reduceIte]
        by_cases hm1 : obj.rc = -1
        · simp [hm1]
        · simp only [beq_false_of_ne hm1, Bool.false_eq_true, ↓reduceIte]
          exact Or.inr (atomic_add1_lt_zero obj.rc hneg hm1)
  | promoteAtomic =>
      unfold step; simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hmin : obj.rc = INT32_MIN
      · simp [hmin, min_lt_zero]
      · simp [beq_false_of_ne hmin, hneg]
  | writeUnique =>
      unfold step; simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hb0]; exact Or.inr hneg

theorem freed_absorbing : FreedAbsorbingSpec := by
  intro obj op hdead; unfold step; simp [hdead]

private theorem freed_runOps (ops : List PerceusOp) :
    ∀ obj : RcObject, obj.alive = false → (runOps obj ops).alive = false := by
  induction ops with
  | nil => intro _ h; exact h
  | cons op _ ih => intro obj h; simp only [runOps, (freed_absorbing obj op h).1]; exact ih obj h

theorem atomic_irreversible : AtomicIrreversibleSpec := by
  intro obj ops
  induction ops generalizing obj with
  | nil => intro _ hneg; exact Or.inr hneg
  | cons op rest ih =>
      intro halive hneg; simp only [runOps]
      cases atomic_step_preserves obj op halive hneg with
      | inl hdead => exact Or.inl (freed_runOps rest (step obj op).obj hdead)
      | inr hneg' =>
          cases halive' : (step obj op).obj.alive with
          | false => exact Or.inl (freed_runOps rest (step obj op).obj halive')
          | true => exact ih (step obj op).obj halive' hneg'

theorem local_dup_saturates : LocalDupSaturatesSpec := by
  intro obj halive hmax; unfold step rcClass
  have h1 : (INT32_MAX == INT32_MIN) = false := by decide
  have h2 : INT32_MAX ≥ 0 := by decide
  have h3 : (INT32_MIN == 0) = false := by decide
  have h4 : ¬ (INT32_MIN > 0) := by decide
  simp [halive, hmax, h1, h2, h3, h4]

theorem promote_yields_negative : PromoteYieldsNegativeSpec := by
  intro obj halive hge
  have ⟨_, hhi⟩ := int32_bounds obj.rc
  have hgeInt : 0 ≤ obj.rc.toInt := by have := Int32.le_iff_toInt_le.mp hge; have : (0 : Int32).toInt = 0 := rfl; omega
  have hneMin : (obj.rc == INT32_MIN) = false := beq_false_of_ne fun h => by rw [h, int32_min_toInt] at hgeInt; omega
  have hnotLt : ¬ (obj.rc < 0) := fun h => by have := Int32.lt_iff_toInt_lt.mp h; have : (0 : Int32).toInt = 0 := rfl; omega
  unfold step; simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hneMin, hnotLt]
  by_cases hmax : obj.rc = INT32_MAX
  · simp only [hmax, beq_self_eq_true, ↓reduceIte]; exact ⟨trivial, min_lt_zero⟩
  · simp only [beq_false_of_ne hmax, Bool.false_eq_true, ↓reduceIte]; refine ⟨trivial, ?_⟩
    have hmaxNe : obj.rc.toInt ≠ 2147483647 := fun hEq => hmax (Int32.toInt_inj.mp (by rw [int32_max_toInt]; exact hEq))
    rw [Int32.lt_iff_toInt_lt, Int32.toInt_neg, Int32.toInt_add]
    have h1 : (1 : Int32).toInt = 1 := rfl; have hz : (0 : Int32).toInt = 0 := rfl
    rw [bmod_id (obj.rc.toInt + (1 : Int32).toInt) (by omega) (by omega)]
    rw [bmod_id (-(obj.rc.toInt + (1 : Int32).toInt)) (by omega) (by omega)]; omega

theorem perceus_i32_soundness : PerceusI32Spec :=
  ⟨drop_reuse_only_unique, write_unique_only_unique, sticky_immortal, atomic_irreversible,
   local_dup_saturates, promote_yields_negative, freed_absorbing⟩

end VuroModel
