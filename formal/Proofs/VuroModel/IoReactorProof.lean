import Specs.Models.IoReactorModel

/-!
# Soundness Proofs for `IoReactorModel` (Gap G10 + Static Allocation & Crash Recovery)
-/

namespace VuroModel

open Specs.Models.IoReactorModel

private theorem removeInFlight_len_le (opId : UInt32) :
    ∀ xs : List InFlightOp, (removeInFlight opId xs).2.length ≤ xs.length
  | [] => Nat.le_refl 0
  | op :: rest => by
      simp only [removeInFlight]
      by_cases h : (op.opId == opId)
      · simp only [h, ↓reduceIte, List.length_cons]
        exact Nat.le_succ _
      · simp only [h, Bool.false_eq_true, ↓reduceIte, List.length_cons]
        exact Nat.succ_le_succ (removeInFlight_len_le opId rest)

private theorem wakeExactAux_spec (addr : UInt64) :
    ∀ (ws : List FutexWaiter) (n : Nat),
      (wakeExactAux addr n ws).1.length = Nat.min n (countAddr ws addr) ∧
      countAddr (wakeExactAux addr n ws).2 addr =
        countAddr ws addr - Nat.min n (countAddr ws addr) ∧
      ∀ addr₂ : UInt64, addr ≠ addr₂ →
        countAddr (wakeExactAux addr n ws).2 addr₂ = countAddr ws addr₂
  | [], n => by
      cases n <;> simp [wakeExactAux, countAddr]
  | w :: rest, 0 => by
      simp [wakeExactAux, countAddr]
  | w :: rest, n + 1 => by
      simp only [wakeExactAux, countAddr]
      by_cases haddr : w.addr = addr
      · have hb : (w.addr == addr) = true := beq_iff_eq.mpr haddr
        simp only [hb, ↓reduceIte]
        have ⟨hLen, hRem, hOther⟩ := wakeExactAux_spec addr rest n
        refine ⟨?_, ?_, ?_⟩
        · simp only [List.length_cons, hLen, Nat.min_def]
          split <;> split <;> omega
        · rw [hRem]
          simp only [Nat.min_def]
          split <;> split <;> omega
        · intro addr₂ hne
          have hneW : (w.addr == addr₂) = false := by
            apply beq_false_of_ne
            rw [haddr]
            exact hne
          simp only [hneW, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
          exact hOther addr₂ hne
      · have hb : (w.addr == addr) = false := beq_false_of_ne haddr
        simp only [hb, Bool.false_eq_true, ↓reduceIte]
        have ⟨hLen, hRem, hOther⟩ := wakeExactAux_spec addr rest (n + 1)
        refine ⟨?_, ?_, ?_⟩
        · simpa using hLen
        · simp only [countAddr, hb, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
          exact hRem
        · intro addr₂ hne
          simp only [countAddr]
          rw [hOther addr₂ hne]

theorem static_disallows_heap_alloc : StaticDisallowsHeapAllocSpec := by
  intro s count hstatic
  simp [step, hstatic]

theorem op_pool_capacity_bounded : OpPoolCapacityBoundedSpec := by
  intro s op hbound
  cases op with
  | growSlabPool count =>
      cases hph : s.phase <;> simp [step, hph, hbound]
  | enterStatic =>
      cases hph : s.phase <;> simp [step, hph, hbound]
  | setSubmitting flag =>
      cases hph : s.phase <;> simp [step, hph, hbound]
  | submitOp opId slabIdx =>
      cases hph : s.phase with
      | init => simp [step, hph, hbound]
      | deinit => simp [step, hph, hbound]
      | static =>
          simp only [step, hph]
          by_cases hsub : s.submitting
          · simp [hsub, hbound]
          · simp only [hsub, Bool.false_eq_true, ↓reduceIte]
            by_cases hfull : s.inFlight.length ≥ s.opCap
            · simp [hfull, hbound]
            · simp only [hfull, ↓reduceIte]
              cases hslot : s.slabs[slabIdx]? with
              | none => exact hbound
              | some st =>
                  cases st with
                  | leased => exact hbound
                  | poisoned => exact hbound
                  | free =>
                      simp only [List.length_append, List.length_cons, List.length_nil]
                      omega
  | completeOp opId poison =>
      cases hph : s.phase with
      | init => simp [step, hph, hbound]
      | deinit => simp [step, hph, hbound]
      | static =>
          simp only [step, hph]
          cases hrem : removeInFlight opId s.inFlight with
          | mk found rem =>
              cases found with
              | none => exact hbound
              | some op' =>
                  have hle := removeInFlight_len_le opId s.inFlight
                  rw [hrem] at hle
                  exact Nat.le_trans hle hbound
  | poisonSlab slabIdx =>
      cases hslot : s.slabs[slabIdx]? <;> simp [step, hslot, hbound]
  | crashRestart quiesced =>
      simp [step]
  | deinit =>
      simp [step]
  | futexWait addr tid curVal expVal dl =>
      simp only [step]
      split <;> exact hbound
  | futexWakeExact addr n =>
      simp only [step]
      exact hbound

theorem poisoned_slab_never_leased : PoisonedSlabNeverLeasedSpec := by
  intro s op idx hpois
  cases op with
  | growSlabPool count =>
      cases hph : s.phase with
      | init =>
          simp only [step, hph]
          have hlt : idx < s.slabs.length := (List.getElem?_eq_some_iff.mp hpois).1
          rw [List.getElem?_append_left hlt]
          exact hpois
      | static => simp [step, hph, hpois]
      | deinit => simp [step, hph, hpois]
  | enterStatic =>
      cases hph : s.phase <;> simp [step, hph, hpois]
  | setSubmitting flag =>
      cases hph : s.phase <;> simp [step, hph, hpois]
  | submitOp opId slabIdx =>
      cases hph : s.phase with
      | init => simp [step, hph, hpois]
      | deinit => simp [step, hph, hpois]
      | static =>
          simp only [step, hph]
          by_cases hsub : s.submitting
          · simp [hsub, hpois]
          · simp only [hsub, Bool.false_eq_true, ↓reduceIte]
            by_cases hfull : s.inFlight.length ≥ s.opCap
            · simp [hfull, hpois]
            · simp only [hfull, ↓reduceIte]
              cases hslot : s.slabs[slabIdx]? with
              | none => exact hpois
              | some st =>
                  cases st with
                  | leased => exact hpois
                  | poisoned => exact hpois
                  | free =>
                      have hne : slabIdx ≠ idx := by
                        intro hEq
                        subst hEq
                        rw [hpois] at hslot
                        cases hslot
                      dsimp only
                      rw [List.getElem?_set_ne hne]
                      exact hpois
  | completeOp opId poison =>
      cases hph : s.phase with
      | init => simp [step, hph, hpois]
      | deinit => simp [step, hph, hpois]
      | static =>
          simp only [step, hph]
          cases hrem : removeInFlight opId s.inFlight with
          | mk found rem =>
              cases found with
              | none => exact hpois
              | some op' =>
                  dsimp only
                  by_cases heq : op'.slabIdx = idx
                  · subst heq
                    have hlt : op'.slabIdx < s.slabs.length := (List.getElem?_eq_some_iff.mp hpois).1
                    rw [hpois]
                    dsimp only
                    rw [List.getElem?_set_self hlt]
                  · rw [List.getElem?_set_ne heq]
                    exact hpois
  | poisonSlab slabIdx =>
      simp only [step]
      cases hslot : s.slabs[slabIdx]? with
      | none => exact hpois
      | some _ =>
          dsimp only
          by_cases heq : slabIdx = idx
          · subst heq
            have hlt : slabIdx < s.slabs.length := (List.getElem?_eq_some_iff.mp hpois).1
            rw [List.getElem?_set_self hlt]
          · rw [List.getElem?_set_ne heq]
            exact hpois
  | crashRestart quiesced =>
      simp only [step, List.getElem?_map, hpois]
      rfl
  | deinit =>
      simp [step, hpois]
  | futexWait addr tid curVal expVal dl =>
      simp only [step]
      split <;> exact hpois
  | futexWakeExact addr n =>
      simp only [step]
      exact hpois

theorem submit_poisoned_rejected : SubmitPoisonedRejectedSpec := by
  intro s opId idx hph hsub hcap hpois
  have hnotfull : ¬ (s.inFlight.length ≥ s.opCap) := by omega
  simp [step, hph, hsub, hnotfull, hpois]

theorem reentrant_submit_rejected : ReentrantSubmitRejectedSpec := by
  intro s opId idx hph hsub
  simp [step, hph, hsub]

theorem futex_wake_exact_count : FutexWakeExactCountSpec := by
  intro s addr n
  have ⟨hLen, hRem, _⟩ := wakeExactAux_spec addr s.futexWaiters n
  simp [step, hLen, hRem]

theorem futex_no_lost_wakeup_collision : FutexNoLostWakeupCollisionSpec := by
  intro s addr₁ addr₂ n hne
  have ⟨_, _, hOther⟩ := wakeExactAux_spec addr₁ s.futexWaiters n
  simp only [step]
  exact hOther addr₂ hne

theorem io_reactor_soundness : IoReactorSpec :=
  ⟨static_disallows_heap_alloc,
   op_pool_capacity_bounded,
   poisoned_slab_never_leased,
   submit_poisoned_rejected,
   reentrant_submit_rejected,
   futex_wake_exact_count,
   futex_no_lost_wakeup_collision⟩

end VuroModel
