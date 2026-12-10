import Specs.HandleSafety

/-!
# Proofs of VURO Generational `Pool<T>` / `Handle<T>` Memory Safety
-/

namespace VuroFormal

open Specs.HandleSafety

private theorem slot_gen_lt_get_none {α : Type} (p : Pool α) (h : Handle) (s : Slot α)
    (hs : p[h.idx]? = some s) (hlt : h.gen < s.gen) :
    poolGet p h = none := by
  simp only [poolGet, hs]
  have hne : (s.gen == h.gen) = false := by
    apply beq_false_of_ne
    omega
  simp [hne]

private theorem findFreeSlotAux_spec {α : Type} :
    ∀ (p : Pool α) (k idx : Nat),
      findFreeSlotAux p k = some idx →
      k ≤ idx ∧ ∃ s : Slot α, p[idx - k]? = some s ∧ s.occupied = false
  | [], _, _, h => by simp [findFreeSlotAux] at h
  | s :: rest, k, idx, h => by
      simp only [findFreeSlotAux] at h
      cases hocc : s.occupied
      · simp [hocc] at h
        subst h
        exact ⟨Nat.le_refl k, s, by simp, hocc⟩
      · simp [hocc] at h
        have ⟨hle, s', hs', hocc'⟩ := findFreeSlotAux_spec rest (k + 1) idx h
        have hk : k ≤ idx := Nat.le_of_succ_le hle
        have hsub : idx - k = (idx - (k + 1)) + 1 := by omega
        refine ⟨hk, s', ?_, hocc'⟩
        rw [hsub]
        simpa using hs'

private theorem findFreeSlot_spec {α : Type} (p : Pool α) (idx : Nat)
    (h : findFreeSlot p = some idx) :
    ∃ s : Slot α, p[idx]? = some s ∧ s.occupied = false := by
  have ⟨_, s, hs, hocc⟩ := findFreeSlotAux_spec p 0 idx h
  simpa using ⟨s, hs, hocc⟩

private theorem poolFree_bumps_gen {α : Type} (p : Pool α) (h : Handle)
    (hlive : IsLive p h) :
    (poolFree p h)[h.idx]? = some { occupied := false, gen := h.gen + 1, value := none } := by
  rcases hlive with ⟨s, hs, hocc, hgen⟩
  have hlt : h.idx < p.length := (List.getElem?_eq_some_iff.mp hs).1
  simp only [poolFree, hs, hocc, hgen, beq_self_eq_true, Bool.and_self, ↓reduceIte, freeSlot]
  rw [List.getElem?_set_self hlt]

private theorem gen_monotone_free {α : Type} (p : Pool α) (h : Handle) (i : Nat) (s : Slot α)
    (hs : p[i]? = some s) :
    ∃ s' : Slot α, (poolFree p h)[i]? = some s' ∧ s.gen ≤ s'.gen := by
  simp only [poolFree]
  cases hslot : p[h.idx]? with
  | none => exact ⟨s, hs, Nat.le_refl _⟩
  | some target =>
      by_cases hmatch : target.occupied && target.gen == h.gen
      · simp only [hmatch, ↓reduceIte]
        by_cases heq : h.idx = i
        · subst heq
          rw [hs] at hslot
          injection hslot with hts
          subst hts
          have hlt : h.idx < p.length := (List.getElem?_eq_some_iff.mp hs).1
          rw [List.getElem?_set_self hlt]
          exact ⟨freeSlot s, rfl, Nat.le_succ s.gen⟩
        · rw [List.getElem?_set_ne heq]
          exact ⟨s, hs, Nat.le_refl _⟩
      · simp only [hmatch, Bool.false_eq_true, ↓reduceIte]
        exact ⟨s, hs, Nat.le_refl _⟩

private theorem gen_monotone_append {α : Type} (p : Pool α) (slot : Slot α) (i : Nat) (s : Slot α)
    (hs : p[i]? = some s) :
    ∃ s' : Slot α, (p ++ [slot])[i]? = some s' ∧ s.gen ≤ s'.gen := by
  have hlt : i < p.length := (List.getElem?_eq_some_iff.mp hs).1
  rw [List.getElem?_append_left hlt]
  exact ⟨s, hs, Nat.le_refl _⟩

private theorem gen_monotone_alloc {α : Type} (p : Pool α) (v : α) (i : Nat) (s : Slot α)
    (hs : p[i]? = some s) :
    ∃ s' : Slot α, (poolAlloc p v).1[i]? = some s' ∧ s.gen ≤ s'.gen := by
  unfold poolAlloc
  cases hfind : findFreeSlot p with
  | none =>
      exact gen_monotone_append p { occupied := true, gen := 0, value := some v } i s hs
  | some idx =>
      dsimp only
      cases hslot : p[idx]? with
      | none =>
          exact gen_monotone_append p { occupied := true, gen := 0, value := some v } i s hs
      | some target =>
          dsimp only
          by_cases heq : idx = i
          · subst heq
            rw [hs] at hslot
            injection hslot with hts
            subst hts
            have hlt : idx < p.length := (List.getElem?_eq_some_iff.mp hs).1
            rw [List.getElem?_set_self hlt]
            exact ⟨allocSlot s v, rfl, Nat.le_refl s.gen⟩
          · rw [List.getElem?_set_ne heq]
            exact ⟨s, hs, Nat.le_refl _⟩

private theorem gen_monotone_reallocAt {α : Type} (p : Pool α) (idx : Nat) (v : α)
    (i : Nat) (s : Slot α) (hs : p[i]? = some s) :
    ∃ s' : Slot α, (poolReallocAt p idx v).1[i]? = some s' ∧ s.gen ≤ s'.gen := by
  unfold poolReallocAt
  cases hslot : p[idx]? with
  | none => exact gen_monotone_alloc p v i s hs
  | some target =>
      dsimp only
      cases hocc : target.occupied
      · simp only [Bool.not_false, ↓reduceIte]
        by_cases heq : idx = i
        · subst heq
          rw [hs] at hslot
          injection hslot with hts
          subst hts
          have hlt : idx < p.length := (List.getElem?_eq_some_iff.mp hs).1
          rw [List.getElem?_set_self hlt]
          exact ⟨allocSlot s v, rfl, Nat.le_refl s.gen⟩
        · rw [List.getElem?_set_ne heq]
          exact ⟨s, hs, Nat.le_refl _⟩
      · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        exact gen_monotone_alloc p v i s hs

private theorem gen_monotone_step {α : Type} (p : Pool α) (op : PoolOp α)
    (i : Nat) (s : Slot α) (hs : p[i]? = some s) :
    ∃ s' : Slot α, (stepPoolOp p op)[i]? = some s' ∧ s.gen ≤ s'.gen := by
  cases op with
  | alloc v => exact gen_monotone_alloc p v i s hs
  | reallocAt idx v => exact gen_monotone_reallocAt p idx v i s hs
  | free h => exact gen_monotone_free p h i s hs

private theorem gen_monotone_run {α : Type} (ops : List (PoolOp α)) :
    ∀ (p : Pool α) (i : Nat) (s : Slot α),
      p[i]? = some s →
      ∃ s' : Slot α, (runPoolOps p ops)[i]? = some s' ∧ s.gen ≤ s'.gen := by
  induction ops with
  | nil =>
      intro p i s hs
      exact ⟨s, hs, Nat.le_refl _⟩
  | cons op rest ih =>
      intro p i s hs
      have ⟨s1, hs1, hle1⟩ := gen_monotone_step p op i s hs
      have ⟨s2, hs2, hle2⟩ := ih (stepPoolOp p op) i s1 hs1
      exact ⟨s2, hs2, Nat.le_trans hle1 hle2⟩

private theorem poolAlloc_valid {α : Type} (p : Pool α) (v : α) :
    poolGet (poolAlloc p v).1 (poolAlloc p v).2 = some v := by
  unfold poolAlloc
  cases hfind : findFreeSlot p with
  | none =>
      dsimp only [poolGet]
      rw [List.getElem?_append_right (Nat.le_refl p.length)]
      simp
  | some idx =>
      dsimp only
      cases hslot : p[idx]? with
      | none =>
          dsimp only [poolGet]
          rw [List.getElem?_append_right (Nat.le_refl p.length)]
          simp
      | some s =>
          have hlt : idx < p.length := (List.getElem?_eq_some_iff.mp hslot).1
          dsimp only [poolGet]
          rw [List.getElem?_set_self hlt]
          simp [allocSlot]

theorem free_invalidates_handle : FreeInvalidatesHandleSpec := by
  intro α p h
  unfold poolFree
  cases hslot : p[h.idx]? with
  | none =>
      simp [poolGet, hslot]
  | some s =>
      dsimp only
      by_cases hmatch : s.occupied && s.gen == h.gen
      · simp only [hmatch, ↓reduceIte, poolGet]
        have hlt : h.idx < p.length := (List.getElem?_eq_some_iff.mp hslot).1
        rw [List.getElem?_set_self hlt]
        simp [freeSlot]
      · simp only [hmatch, Bool.false_eq_true, ↓reduceIte, poolGet, hslot]

theorem realloc_rejects_stale_handle : ReallocRejectsStaleHandleSpec := by
  intro α p h v hlive
  have hp1 : (poolFree p h)[h.idx]? = some { occupied := false, gen := h.gen + 1, value := none } :=
    poolFree_bumps_gen p h hlive
  have hlt : h.idx < (poolFree p h).length := (List.getElem?_eq_some_iff.mp hp1).1
  dsimp only
  simp only [poolReallocAt, hp1, Bool.not_false, ↓reduceIte]
  refine ⟨?_, ?_, trivial, trivial⟩
  · simp only [poolGet]
    rw [List.getElem?_set_self hlt]
    have hne : (h.gen + 1 == h.gen) = false := by
      apply beq_false_of_ne
      omega
    simp [allocSlot, hne]
  · simp only [poolGet]
    rw [List.getElem?_set_self hlt]
    simp [allocSlot]

theorem alloc_after_free_rejects_stale_handle : AllocAfterFreeRejectsStaleHandleSpec := by
  intro α p h v hlive
  dsimp only
  constructor
  · have hp1 := poolFree_bumps_gen p h hlive
    have ⟨s', hs', hle⟩ := gen_monotone_alloc (poolFree p h) v h.idx _ hp1
    dsimp only at hle
    exact slot_gen_lt_get_none (poolAlloc (poolFree p h) v).1 h s' hs' (by omega)
  · exact poolAlloc_valid (poolFree p h) v

theorem aba_permanent_immunity : AbaPermanentImmunitySpec := by
  intro α p h ops hlive
  have hp1 := poolFree_bumps_gen p h hlive
  have ⟨s', hs', hle⟩ := gen_monotone_run ops (poolFree p h) h.idx _ hp1
  dsimp only at hle
  exact slot_gen_lt_get_none (runPoolOps (poolFree p h) ops) h s' hs' (by omega)

theorem free_preserves_other_handles : FreePreservesOtherHandlesSpec := by
  intro α p h₁ h₂ hne
  unfold poolFree
  cases hslot : p[h₁.idx]? with
  | none => rfl
  | some s =>
      dsimp only
      by_cases hmatch : s.occupied && s.gen == h₁.gen
      · simp only [hmatch, ↓reduceIte, poolGet]
        rw [List.getElem?_set_ne hne]
      · simp only [hmatch, Bool.false_eq_true, ↓reduceIte]

theorem alloc_preserves_live_handles : AllocPreservesLiveHandlesSpec := by
  intro α p v h hlive
  have hget_some : ∃ s : Slot α, p[h.idx]? = some s ∧ s.occupied = true ∧ s.gen = h.gen := by
    cases hslot : p[h.idx]? with
    | none =>
        simp [poolGet, hslot] at hlive
    | some s =>
        simp only [poolGet, hslot] at hlive
        cases hocc : s.occupied
        · simp [hocc] at hlive
        · cases hgen : (s.gen == h.gen)
          · simp [hocc, hgen] at hlive
          · exact ⟨s, rfl, hocc, eq_of_beq hgen⟩
  rcases hget_some with ⟨s, hs, hocc, _⟩
  have hlt : h.idx < p.length := (List.getElem?_eq_some_iff.mp hs).1
  unfold poolAlloc
  cases hfind : findFreeSlot p with
  | none =>
      dsimp only [poolGet]
      rw [List.getElem?_append_left hlt]
  | some idx =>
      have ⟨sFree, hsFree, hFreeOcc⟩ := findFreeSlot_spec p idx hfind
      dsimp only
      rw [hsFree]
      dsimp only [poolGet]
      have hne : idx ≠ h.idx := by
        intro heq
        subst heq
        rw [hs] at hsFree
        injection hsFree with hss
        subst hss
        rw [hocc] at hFreeOcc
        cases hFreeOcc
      rw [List.getElem?_set_ne hne]

theorem handle_safety : HandleSafetySpec :=
  ⟨free_invalidates_handle,
   realloc_rejects_stale_handle,
   alloc_after_free_rejects_stale_handle,
   aba_permanent_immunity,
   free_preserves_other_handles,
   alloc_preserves_live_handles⟩

end VuroFormal
