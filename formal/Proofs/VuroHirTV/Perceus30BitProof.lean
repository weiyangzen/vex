import Specs.HirTV.Perceus30BitSpec

/-! # Soundness Proofs for `VuroHIR` Perceus 30-Bit Sticky FBIP Pass (`plt#PLT-013`) -/

namespace VuroHirTV

open Specs.HirTV.Perceus30BitSpec

private theorem int32_min_toInt : INT32_MIN.toInt = -2147483648 := rfl
private theorem rc_sticky_toInt : RC_STICKY.toInt = -1073741824 := rfl
private theorem rc_max_local_toInt : RC_MAX_LOCAL.toInt = 1073741823 := rfl
private theorem zero_toInt : (0 : Int32).toInt = 0 := rfl
private theorem one_toInt : (1 : Int32).toInt = 1 := rfl
private theorem neg_one_toInt : (-1 : Int32).toInt = -1 := rfl

private theorem sticky_le_max : RC_STICKY ≤ RC_MAX_LOCAL := by decide
private theorem sticky_lt_zero : RC_STICKY < 0 := by decide
private theorem zero_le_max : (0 : Int32) ≤ RC_MAX_LOCAL := by decide

private theorem int32_bounds (x : Int32) : -2147483648 ≤ x.toInt ∧ x.toInt ≤ 2147483647 := by
  have h1 := x.le_toInt
  have h2 := x.toInt_le
  rw [Int32.toInt_maxValue] at h2
  omega

private theorem bmod32_id (z : Int) (hlo : -2147483648 ≤ z) (hhi : z ≤ 2147483647) :
    z.bmod (2 ^ 32) = z := by
  simp only [Int.bmod]
  split <;> omega

/-- `dropReuseLocal` emits an FBIP reuse token iff the object is alive and strictly unique (`rc == 0`). -/
theorem drop_reuse_local_only_unique : DropReuseLocalOnlyUniqueSpec := by
  intro obj
  unfold step
  cases halive : obj.alive with
  | false => simp [isReuseOutcome]
  | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_and]
      by_cases hsticky : obj.rc ≤ RC_STICKY
      · have hne0 : obj.rc ≠ 0 := fun h0 => by
          have := Int32.le_iff_toInt_le.mp hsticky
          rw [h0, zero_toInt, rc_sticky_toInt] at this; omega
        simp [hsticky, hne0, isReuseOutcome]
      · simp only [hsticky, ↓reduceIte]
        by_cases hneg : obj.rc < 0
        · have hne0 : obj.rc ≠ 0 := fun h0 => by
            have := Int32.lt_iff_toInt_lt.mp hneg
            rw [h0] at this; omega
          simp [hneg, hne0, isReuseOutcome]
        · simp only [hneg, ↓reduceIte]
          by_cases h0 : obj.rc = 0
          · simp [h0, isReuseOutcome]
          · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte, h0, iff_false]
            split <;> simp [isReuseOutcome]

/-- `dropReuseAtomic` emits an FBIP reuse token iff the object is alive and at its final atomic ref (`rc == -1`). -/
theorem drop_reuse_atomic_only_last : DropReuseAtomicOnlyLastSpec := by
  intro obj
  unfold step
  cases halive : obj.alive with
  | false => simp [isReuseOutcome]
  | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_and]
      by_cases hsticky : obj.rc ≤ RC_STICKY
      · have hnem1 : obj.rc ≠ -1 := fun hm1 => by
          have := Int32.le_iff_toInt_le.mp hsticky
          rw [hm1, neg_one_toInt, rc_sticky_toInt] at this; omega
        simp [hsticky, hnem1, isReuseOutcome]
      · simp only [hsticky, ↓reduceIte]
        by_cases hge : obj.rc ≥ 0
        · have hnem1 : obj.rc ≠ -1 := fun hm1 => by
            have := Int32.le_iff_toInt_le.mp hge
            rw [hm1, neg_one_toInt, zero_toInt] at this; omega
          simp [hge, hnem1, isReuseOutcome]
        · simp only [hge, ↓reduceIte]
          by_cases hm1 : obj.rc = -1
          · simp [hm1, isReuseOutcome]
          · simp [beq_false_of_ne hm1, hm1, isReuseOutcome]

private theorem sticky_rc_op_fixed (obj : RcObject) (op : PerceusOp)
    (halive : obj.alive = true) (hsticky : obj.rc ≤ RC_STICKY) (hrcOp : isRcOp op = true) :
    (step obj op).obj = obj := by
  cases op with
  | allocReused _ _ => simp [isRcOp] at hrcOp
  | dupLocal | dropLocal | dropReuseLocal | promoteAtomic | dupAtomic | dropAtomic | dropReuseAtomic =>
      simp [step, halive, hsticky]

/-- Once inside the sticky guard band (`rc ≤ RC_STICKY`), no sequence of RC ops ever frees or exits the band. -/
theorem sticky_guard_band_absorbing : StickyGuardBandAbsorbingSpec := by
  intro obj ops halive hsticky hall
  suffices hEq : runOps obj ops = obj by
    rw [hEq]; exact ⟨halive, hsticky⟩
  induction ops with
  | nil => rfl
  | cons op rest ih =>
      have hop : isRcOp op = true := hall op (List.Mem.head _)
      have hrest : ∀ o ∈ rest, isRcOp o = true := fun o hm => hall o (List.Mem.tail _ hm)
      simp only [runOps, sticky_rc_op_fixed obj op halive hsticky hop]
      exact ih hrest

/-- The sticky guard band provides exact `2^30 = 1073741824` headroom above `INT32_MIN`. -/
theorem sticky_guard_band_headroom : StickyGuardBandHeadroomSpec := by
  intro k hk
  unfold STICKY_HEADROOM at hk
  rw [int32_min_toInt, rc_sticky_toInt]
  omega

/-- Sticky guard band objects never emit reuse tokens and are never overwritten by FBIP reuse. -/
theorem sticky_guard_band_never_reused : StickyGuardBandNeverReusedSpec := by
  intro obj reqSize v halive hsticky
  simp [fbipDropAndAllocLocal, fbipDropAndAllocAtomic, step, isReuseOutcome, halive, hsticky]

/-- Freed objects are absorbing under all RC ops and reject them with `errFreed`. -/
theorem freed_absorbing_rc : FreedAbsorbingRcSpec := by
  intro obj op hdead hrcOp
  cases op with
  | allocReused _ _ => simp [isRcOp] at hrcOp
  | dupLocal | dropLocal | dropReuseLocal | promoteAtomic | dupAtomic | dropAtomic | dropReuseAtomic =>
      simp [step, hdead]

/-- Local `dupLocal` at `RC_MAX_LOCAL` saturates cleanly into `RC_STICKY`. -/
theorem local_dup_saturates_to_sticky : LocalDupSaturatesSpec := by
  intro obj halive hmax
  have h1 : ¬ (RC_MAX_LOCAL ≤ RC_STICKY) := by decide
  have h2 : ¬ (RC_MAX_LOCAL < 0) := by decide
  simp [step, halive, hmax, h1, h2]

/-- Atomic `dupAtomic` at `RC_STICKY + 1` saturates cleanly into `RC_STICKY`. -/
theorem atomic_dup_saturates_to_sticky : AtomicDupSaturatesSpec := by
  intro obj halive hrc
  have h1 : ¬ (RC_STICKY + 1 ≤ RC_STICKY) := by decide
  have h2 : ¬ (RC_STICKY + 1 ≥ 0) := by decide
  simp [step, halive, hrc, h1, h2]

/-- `promoteAtomic` maps every live local count `0 ≤ rc < RC_MAX_LOCAL` strictly into `(RC_STICKY, 0)`. -/
theorem promote_atomic_exact_encoding : PromoteAtomicExactSpec := by
  intro obj halive hge hlt
  have hgeInt : 0 ≤ obj.rc.toInt := by
    have := Int32.le_iff_toInt_le.mp hge; rw [zero_toInt] at this; exact this
  have hltInt : obj.rc.toInt < 1073741823 := by
    have := Int32.lt_iff_toInt_lt.mp hlt; rw [rc_max_local_toInt] at this; exact this
  have hnotSticky : ¬ (obj.rc ≤ RC_STICKY) := fun h => by
    have := Int32.le_iff_toInt_le.mp h; rw [rc_sticky_toInt] at this; omega
  have hnotNeg : ¬ (obj.rc < 0) := fun h => by
    have := Int32.lt_iff_toInt_lt.mp h; rw [zero_toInt] at this; omega
  have hnotGeMax : ¬ (obj.rc ≥ RC_MAX_LOCAL) := fun h => by
    have := Int32.le_iff_toInt_le.mp h; rw [rc_max_local_toInt] at this; omega
  unfold step
  simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnotSticky, hnotNeg, hnotGeMax]
  refine ⟨trivial, ?_, ?_⟩
  · rw [Int32.lt_iff_toInt_lt, Int32.toInt_neg, Int32.toInt_add, one_toInt, rc_sticky_toInt]
    rw [bmod32_id (obj.rc.toInt + 1) (by omega) (by omega)]
    rw [bmod32_id (-(obj.rc.toInt + 1)) (by omega) (by omega)]
    omega
  · rw [Int32.lt_iff_toInt_lt, Int32.toInt_neg, Int32.toInt_add, one_toInt, zero_toInt]
    rw [bmod32_id (obj.rc.toInt + 1) (by omega) (by omega)]
    rw [bmod32_id (-(obj.rc.toInt + 1)) (by omega) (by omega)]
    omega

private theorem atomic_sub1_lt_zero (rc : Int32) (hgt : ¬ (rc ≤ RC_STICKY)) (hneg : rc < 0) :
    rc - 1 < 0 := by
  have hgtInt : -1073741824 < rc.toInt := by
    have hnot : ¬ (rc.toInt ≤ -1073741824) := fun h =>
      hgt (Int32.le_iff_toInt_le.mpr (by rw [rc_sticky_toInt]; exact h))
    omega
  have hnegInt : rc.toInt < 0 := by
    have := Int32.lt_iff_toInt_lt.mp hneg; rw [zero_toInt] at this; exact this
  rw [Int32.lt_iff_toInt_lt, Int32.toInt_sub, one_toInt, zero_toInt]
  rw [bmod32_id (rc.toInt - 1) (by omega) (by omega)]
  omega

private theorem atomic_add1_lt_zero (rc : Int32) (hneg : rc < 0) (hm1 : rc ≠ -1) :
    rc + 1 < 0 := by
  have ⟨hlo, _⟩ := int32_bounds rc
  have hnegInt : rc.toInt < 0 := by
    have := Int32.lt_iff_toInt_lt.mp hneg; rw [zero_toInt] at this; exact this
  have hm1Ne : rc.toInt ≠ -1 := fun h => hm1 (Int32.toInt_inj.mp (by rw [neg_one_toInt]; exact h))
  rw [Int32.lt_iff_toInt_lt, Int32.toInt_add, one_toInt, zero_toInt]
  rw [bmod32_id (rc.toInt + 1) (by omega) (by omega)]
  omega

private theorem freed_rc_op_fixed (obj : RcObject) (op : PerceusOp)
    (hdead : obj.alive = false) (hrcOp : isRcOp op = true) :
    (step obj op).obj = obj := by
  cases op with
  | allocReused _ _ => simp [isRcOp] at hrcOp
  | dupLocal | dropLocal | dropReuseLocal | promoteAtomic | dupAtomic | dropAtomic | dropReuseAtomic =>
      simp [step, hdead]

private theorem freed_runOps_rc (ops : List PerceusOp) :
    ∀ obj : RcObject, obj.alive = false →
    (∀ op ∈ ops, isRcOp op = true) → (runOps obj ops).alive = false := by
  induction ops with
  | nil => intro _ h _; exact h
  | cons op rest ih =>
      intro obj hdead hall
      have hop : isRcOp op = true := hall op (List.Mem.head _)
      simp only [runOps, freed_rc_op_fixed obj op hdead hop]
      exact ih obj hdead (fun o hm => hall o (List.Mem.tail _ hm))

private theorem atomic_step_preserves (obj : RcObject) (op : PerceusOp)
    (halive : obj.alive = true) (hneg : obj.rc < 0)
    (hrcOp : isRcOp op = true) (hnoReclaim : op ≠ .dropReuseAtomic) :
    (step obj op).obj.alive = false ∨ (step obj op).obj.rc < 0 := by
  by_cases hsticky : obj.rc ≤ RC_STICKY
  · rw [sticky_rc_op_fixed obj op halive hsticky hrcOp]
    exact Or.inr hneg
  · have hnotGe : ¬ (obj.rc ≥ 0) := fun h => by
      have h1 := Int32.lt_iff_toInt_lt.mp hneg
      have h2 := Int32.le_iff_toInt_le.mp h
      omega
    cases op with
    | allocReused _ _ => simp [isRcOp] at hrcOp
    | dropReuseAtomic => exact False.elim (hnoReclaim rfl)
    | dupLocal | dropLocal | dropReuseLocal | promoteAtomic =>
        simp [step, halive, hsticky, hneg]
    | dupAtomic =>
        unfold step
        simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hsticky, hnotGe]
        split
        · exact Or.inr sticky_lt_zero
        · exact Or.inr (atomic_sub1_lt_zero obj.rc hsticky hneg)
    | dropAtomic =>
        unfold step
        simp only [halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hsticky, hnotGe]
        by_cases hm1 : obj.rc = -1
        · simp [hm1]
        · simp only [beq_false_of_ne hm1, Bool.false_eq_true, ↓reduceIte]
          exact Or.inr (atomic_add1_lt_zero obj.rc hneg hm1)

/-- Atomic promotion is irreversible across RC ops (until final free). -/
theorem atomic_promotion_irreversible : AtomicPromotionIrreversibleSpec := by
  intro obj ops
  induction ops generalizing obj with
  | nil => intro _ hneg _; exact Or.inr hneg
  | cons op rest ih =>
      intro halive hneg hall
      have ⟨hop, hne⟩ := hall op (List.Mem.head _)
      have hrest := fun o hm => hall o (List.Mem.tail _ hm)
      simp only [runOps]
      cases atomic_step_preserves obj op halive hneg hop hne with
      | inl hdead =>
          exact Or.inl (freed_runOps_rc rest (step obj op).obj hdead (fun o hm => (hrest o hm).1))
      | inr hneg' =>
          cases halive' : (step obj op).obj.alive with
          | false =>
              exact Or.inl (freed_runOps_rc rest (step obj op).obj halive' (fun o hm => (hrest o hm).1))
          | true =>
              exact ih (step obj op).obj halive' hneg' hrest

private theorem step_preserves_ceiling (obj : RcObject) (op : PerceusOp)
    (hceil : obj.rc ≤ RC_MAX_LOCAL) : (step obj op).obj.rc ≤ RC_MAX_LOCAL := by
  have ⟨hlo, _⟩ := int32_bounds obj.rc
  have hceilInt : obj.rc.toInt ≤ 1073741823 := by
    have := Int32.le_iff_toInt_le.mp hceil; rw [rc_max_local_toInt] at this; exact this
  cases op with
  | allocReused reqSize newPayload =>
      unfold step
      cases obj.reuseToken with
      | none => exact hceil
      | some sz =>
          dsimp only
          split
          · exact zero_le_max
          · exact hceil
  | dupLocal =>
      unfold step
      cases halive : obj.alive with
      | false => simp [hceil]
      | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hsticky : obj.rc ≤ RC_STICKY
          · simp [hsticky, hceil]
          · simp only [hsticky, ↓reduceIte]
            by_cases hneg : obj.rc < 0
            · simp [hneg, hceil]
            · simp only [hneg, ↓reduceIte]
              by_cases hgeMax : obj.rc ≥ RC_MAX_LOCAL
              · simp [hgeMax, sticky_le_max]
              · simp only [hgeMax, ↓reduceIte]
                have hltMax : obj.rc.toInt < 1073741823 := by
                  have hnot : ¬ (1073741823 ≤ obj.rc.toInt) := fun h =>
                    hgeMax (Int32.le_iff_toInt_le.mpr (by rw [rc_max_local_toInt]; exact h))
                  omega
                have hge0 : 0 ≤ obj.rc.toInt := by
                  have hnot : ¬ (obj.rc.toInt < 0) := fun h =>
                    hneg (Int32.lt_iff_toInt_lt.mpr (by rw [zero_toInt]; exact h))
                  omega
                apply Int32.le_iff_toInt_le.mpr
                rw [Int32.toInt_add, one_toInt, rc_max_local_toInt]
                rw [bmod32_id (obj.rc.toInt + 1) (by omega) (by omega)]
                omega
  | dropLocal | dropReuseLocal =>
      unfold step
      cases halive : obj.alive with
      | false => simp [hceil]
      | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hsticky : obj.rc ≤ RC_STICKY
          · simp [hsticky, hceil]
          · simp only [hsticky, ↓reduceIte]
            by_cases hneg : obj.rc < 0
            · simp [hneg, hceil]
            · simp only [hneg, ↓reduceIte]
              by_cases h0 : obj.rc = 0
              · simp [h0, zero_le_max]
              · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte, hceil, ↓reduceIte]
                have hpos : 0 < obj.rc.toInt := by
                  have hnot : ¬ (obj.rc.toInt < 0) := fun h =>
                    hneg (Int32.lt_iff_toInt_lt.mpr (by rw [zero_toInt]; exact h))
                  have hne0 : obj.rc.toInt ≠ 0 := fun h =>
                    h0 (Int32.toInt_inj.mp (by rw [zero_toInt]; exact h))
                  omega
                apply Int32.le_iff_toInt_le.mpr
                rw [Int32.toInt_sub, one_toInt, rc_max_local_toInt]
                rw [bmod32_id (obj.rc.toInt - 1) (by omega) (by omega)]
                omega
  | promoteAtomic =>
      unfold step
      cases halive : obj.alive with
      | false => simp [hceil]
      | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hsticky : obj.rc ≤ RC_STICKY
          · simp [hsticky, hceil]
          · simp only [hsticky, ↓reduceIte]
            by_cases hneg : obj.rc < 0
            · simp [hneg, hceil]
            · simp only [hneg, ↓reduceIte]
              by_cases hgeMax : obj.rc ≥ RC_MAX_LOCAL
              · simp [hgeMax, sticky_le_max]
              · simp only [hgeMax, ↓reduceIte]
                have hge0 : 0 ≤ obj.rc.toInt := by
                  have hnot : ¬ (obj.rc.toInt < 0) := fun h =>
                    hneg (Int32.lt_iff_toInt_lt.mpr (by rw [zero_toInt]; exact h))
                  omega
                apply Int32.le_iff_toInt_le.mpr
                rw [Int32.toInt_neg, Int32.toInt_add, one_toInt, rc_max_local_toInt]
                rw [bmod32_id (obj.rc.toInt + 1) (by omega) (by omega)]
                rw [bmod32_id (-(obj.rc.toInt + 1)) (by omega) (by omega)]
                omega
  | dupAtomic =>
      unfold step
      cases halive : obj.alive with
      | false => simp [hceil]
      | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hsticky : obj.rc ≤ RC_STICKY
          · simp [hsticky, hceil]
          · simp only [hsticky, ↓reduceIte]
            by_cases hge0 : obj.rc ≥ 0
            · simp [hge0, hceil]
            · simp only [hge0, ↓reduceIte]
              split
              · exact sticky_le_max
              · have hneg : obj.rc < 0 := Int32.lt_iff_toInt_lt.mpr (by
                  have hnot : ¬ (0 ≤ obj.rc.toInt) := fun h =>
                    hge0 (Int32.le_iff_toInt_le.mpr (by rw [zero_toInt]; exact h))
                  rw [zero_toInt]; omega)
                have hlt := atomic_sub1_lt_zero obj.rc hsticky hneg
                have hltInt := Int32.lt_iff_toInt_lt.mp hlt
                dsimp only
                apply Int32.le_iff_toInt_le.mpr
                rw [zero_toInt] at hltInt; rw [rc_max_local_toInt]; omega
  | dropAtomic | dropReuseAtomic =>
      unfold step
      cases halive : obj.alive with
      | false => simp [hceil]
      | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hsticky : obj.rc ≤ RC_STICKY
          · simp [hsticky, hceil]
          · simp only [hsticky, ↓reduceIte]
            by_cases hge0 : obj.rc ≥ 0
            · simp [hge0, hceil]
            · simp only [hge0, ↓reduceIte]
              by_cases hm1 : obj.rc = -1
              · simp [hm1, zero_le_max]
              · simp only [beq_false_of_ne hm1, Bool.false_eq_true, ↓reduceIte]
                have hneg : obj.rc < 0 := Int32.lt_iff_toInt_lt.mpr (by
                  have hnot : ¬ (0 ≤ obj.rc.toInt) := fun h =>
                    hge0 (Int32.le_iff_toInt_le.mpr (by rw [zero_toInt]; exact h))
                  rw [zero_toInt]; omega)
                have hlt := atomic_add1_lt_zero obj.rc hneg hm1
                have hltInt := Int32.lt_iff_toInt_lt.mp hlt
                apply Int32.le_iff_toInt_le.mpr
                rw [zero_toInt] at hltInt; rw [rc_max_local_toInt]; omega

/-- Every finite sequence of operations preserves `rc ≤ RC_MAX_LOCAL`. -/
theorem rc_ceiling_invariant : RcCeilingInvariantSpec := by
  intro obj ops
  induction ops generalizing obj with
  | nil => intro h; exact h
  | cons op rest ih =>
      intro h
      exact ih (step obj op).obj (step_preserves_ceiling obj op h)

/-- Size-matched FBIP reuse preserves heap value with zero allocations/leaks/UAF and never clobbers shared objects. -/
theorem fbip_reuse_preserves_semantics : FbipReusePreservesSemanticsSpec := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · -- Case 1: Unique local (`rc = 0`) size-matched FBIP reuse
    intro obj reqSize v halive hrc hsz
    have hnotSticky : ¬ ((0 : Int32) ≤ RC_STICKY) := by decide
    have hnotNeg : ¬ ((0 : Int32) < 0) := by decide
    simp [fbipDropAndAllocLocal, step, halive, hrc, hsz, hnotSticky, hnotNeg]
  · -- Case 2: Last atomic (`rc = -1`) size-matched FBIP reuse
    intro obj reqSize v halive hrc hsz
    have hnotSticky : ¬ ((-1 : Int32) ≤ RC_STICKY) := by decide
    have hnotGe : ¬ ((-1 : Int32) ≥ 0) := by decide
    simp [fbipDropAndAllocAtomic, step, halive, hrc, hsz, hnotSticky, hnotGe]
  · -- Case 3: Local shared (`0 < rc ≤ RC_MAX_LOCAL`) falls back without overwriting live payload
    intro obj reqSize v halive hpos hmax
    have hposInt : 0 < obj.rc.toInt := by
      have := Int32.lt_iff_toInt_lt.mp hpos; rw [zero_toInt] at this; exact this
    have hnotSticky : ¬ (obj.rc ≤ RC_STICKY) := fun h => by
      have := Int32.le_iff_toInt_le.mp h; rw [rc_sticky_toInt] at this; omega
    have hnotNeg : ¬ (obj.rc < 0) := fun h => by
      have := Int32.lt_iff_toInt_lt.mp h; rw [zero_toInt] at this; omega
    have hne0 : (obj.rc == 0) = false := beq_false_of_ne fun h => by
      rw [h, zero_toInt] at hposInt; omega
    unfold fbipDropAndAllocLocal
    simp only [step, halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      hnotSticky, hnotNeg, hne0, hmax]
    exact ⟨trivial, trivial, trivial,
      ⟨{ alive := true, rc := obj.rc - 1, sizeBytes := obj.sizeBytes,
         payload := obj.payload, reuseToken := none }, rfl, rfl, rfl⟩⟩
  · -- Case 4: Atomic shared (`RC_STICKY < rc < -1`) falls back without overwriting live payload
    intro obj reqSize v halive hgtSticky hltm1
    have hgtInt : -1073741824 < obj.rc.toInt := by
      have := Int32.lt_iff_toInt_lt.mp hgtSticky; rw [rc_sticky_toInt] at this; exact this
    have hltInt : obj.rc.toInt < -1 := by
      have := Int32.lt_iff_toInt_lt.mp hltm1; rw [neg_one_toInt] at this; exact this
    have hnotSticky : ¬ (obj.rc ≤ RC_STICKY) := fun h => by
      have := Int32.le_iff_toInt_le.mp h; rw [rc_sticky_toInt] at this; omega
    have hnotGe : ¬ (obj.rc ≥ 0) := fun h => by
      have := Int32.le_iff_toInt_le.mp h; rw [zero_toInt] at this; omega
    have hnem1 : (obj.rc == -1) = false := beq_false_of_ne fun h => by
      rw [h, neg_one_toInt] at hltInt; omega
    unfold fbipDropAndAllocAtomic
    simp only [step, halive, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      hnotSticky, hnotGe, hnem1]
    exact ⟨trivial, trivial, trivial,
      ⟨{ alive := true, rc := obj.rc + 1, sizeBytes := obj.sizeBytes,
         payload := obj.payload, reuseToken := none }, rfl, rfl, rfl⟩⟩

/-- Acceptance by `checkPerceus30BitWitness` implies sticky threshold, unique-reuse flag, and safe trace execution. -/
theorem perceus_30bit_checker_sound : Perceus30BitCheckerSoundSpec := by
  intro w hchk
  unfold checkPerceus30BitWitness at hchk
  simp only [Bool.and_eq_true] at hchk
  exact ⟨eq_of_beq hchk.1.1.1, hchk.1.1.2, hchk.2⟩

/-- Master soundness theorem for the `VuroHIR` Perceus 30-bit FBIP pass. -/
theorem perceus_30bit_soundness : Perceus30BitSpec :=
  ⟨drop_reuse_local_only_unique,
   drop_reuse_atomic_only_last,
   sticky_guard_band_absorbing,
   sticky_guard_band_headroom,
   sticky_guard_band_never_reused,
   local_dup_saturates_to_sticky,
   atomic_dup_saturates_to_sticky,
   promote_atomic_exact_encoding,
   atomic_promotion_irreversible,
   rc_ceiling_invariant,
   freed_absorbing_rc,
   fbip_reuse_preserves_semantics,
   perceus_30bit_checker_sound⟩

end VuroHirTV
