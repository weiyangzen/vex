import Specs.Models.PoolU32Model

/-! # Soundness Proofs for `PoolU32Model` (Gap G02) -/

namespace VuroModel
open Specs.Models.PoolU32Model

private theorem retired_gen_toNat : RETIRED_GEN.toNat = 4294967295 := rfl
private theorem penultimate_gen_toNat : PENULTIMATE_GEN.toNat = 4294967294 := rfl

private theorem findFreeSlotAux_spec :
    ∀ (slots : List SlotU32) (k idx : Nat),
      findFreeSlotAux slots k = some idx →
      k ≤ idx ∧ ∃ s : SlotU32, slots[idx - k]? = some s ∧ s.state = .free ∧ s.gen < RETIRED_GEN
  | [], _, _, h => by simp [findFreeSlotAux] at h
  | s :: rest, k, idx, h => by
      simp only [findFreeSlotAux] at h
      by_cases hcond : (s.state == .free && s.gen < RETIRED_GEN)
      · simp only [hcond, ↓reduceIte] at h; injection h with hEq; subst hEq
        have hc := (Bool.and_eq_true _ _).mp hcond
        exact ⟨Nat.le_refl k, s, by simp, eq_of_beq hc.1, of_decide_eq_true hc.2⟩
      · simp only [hcond, Bool.false_eq_true, ↓reduceIte] at h
        have ⟨hle, s', hs', hst', hlt'⟩ := findFreeSlotAux_spec rest (k + 1) idx h
        have hsub : idx - k = (idx - (k + 1)) + 1 := by omega
        exact ⟨Nat.le_of_succ_le hle, s', by rw [hsub]; simpa using hs', hst', hlt'⟩

private theorem findFreeSlot_spec (slots : List SlotU32) (idx : Nat) (h : findFreeSlot slots = some idx) :
    ∃ s : SlotU32, slots[idx]? = some s ∧ s.state = .free ∧ s.gen < RETIRED_GEN := by
  have ⟨_, s, hs, hst, hlt⟩ := findFreeSlotAux_spec slots 0 idx h
  simpa using ⟨s, hs, hst, hlt⟩

private theorem wf_set {p : PoolU32} {idx : Nat} {s' : SlotU32}
    (hwf : PoolWF p) (hlt : idx < p.slots.length)
    (hs' : s'.state = .retired ↔ s'.gen = RETIRED_GEN) :
    PoolWF { p with slots := p.slots.set idx s' } := by
  intro i s hs
  by_cases heq : idx = i
  · subst heq; rw [List.getElem?_set_self hlt] at hs; injection hs with hss; subst hss; exact hs'
  · rw [List.getElem?_set_ne heq] at hs; exact hwf i s hs

private theorem mono_set {p : PoolU32} {idx i : Nat} {target s s' : SlotU32}
    (ht : p.slots[idx]? = some target) (hs : p.slots[i]? = some s) (hle : target.gen.toNat ≤ s'.gen.toNat) :
    ∃ r : SlotU32, (p.slots.set idx s')[i]? = some r ∧ s.gen.toNat ≤ r.gen.toNat := by
  by_cases heq : idx = i
  · subst heq; rw [hs] at ht; injection ht with hts; subst hts
    rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp hs).1]; exact ⟨s', rfl, hle⟩
  · rw [List.getElem?_set_ne heq]; exact ⟨s, hs, Nat.le_refl _⟩

private theorem bumpOrRetire_wf (g : UInt32) (st : SlotState) (hne : st ≠ .retired) :
    let res := bumpOrRetire g st
    (res.1 = .retired ↔ res.2 = RETIRED_GEN) ∧ g.toNat ≤ res.2.toNat := by
  unfold bumpOrRetire
  by_cases hge : g ≥ PENULTIMATE_GEN
  · simp only [hge, ↓reduceIte]
    have hlt := UInt32.toNat_lt_size g; have hsize : UInt32.size = 4294967296 := rfl
    have hret := retired_gen_toNat; exact ⟨trivial, by omega⟩
  · simp only [hge, ↓reduceIte]
    have hnot : ¬(PENULTIMATE_GEN ≤ g) := hge
    rw [UInt32.le_iff_toNat_le, penultimate_gen_toNat] at hnot
    have hadd : (g + 1).toNat = g.toNat + 1 := by
      rw [UInt32.toNat_add]; have h1 : (1 : UInt32).toNat = 1 := rfl; omega
    have hneGen : g + 1 ≠ RETIRED_GEN := fun heq => by
      have := congrArg UInt32.toNat heq; rw [hadd, retired_gen_toNat] at this; omega
    exact ⟨⟨fun h => False.elim (hne h), fun h => False.elim (hneGen h)⟩, by omega⟩

private theorem bumpOrRetire_strict (g : UInt32) (st : SlotState) (hlt : g < RETIRED_GEN) :
    g.toNat < (bumpOrRetire g st).2.toNat := by
  unfold bumpOrRetire
  have hg : g.toNat < 4294967295 := by rw [UInt32.lt_iff_toNat_lt, retired_gen_toNat] at hlt; exact hlt
  by_cases hge : g ≥ PENULTIMATE_GEN
  · simp only [hge, ↓reduceIte, retired_gen_toNat]; omega
  · simp only [hge, ↓reduceIte]
    have hnot : ¬(PENULTIMATE_GEN ≤ g) := hge
    rw [UInt32.le_iff_toNat_le, penultimate_gen_toNat] at hnot
    have hadd : (g + 1).toNat = g.toNat + 1 := by
      rw [UInt32.toNat_add]; have h1 : (1 : UInt32).toNat = 1 := rfl; omega
    omega

private theorem live_gen_lt_retired {p : PoolU32} {i : Nat} {s : SlotU32}
    (hwf : PoolWF p) (hs : p.slots[i]? = some s) (hst : s.state = .live) : s.gen < RETIRED_GEN := by
  have hneRet : s.gen ≠ RETIRED_GEN := fun hEq => by
    have hret := (hwf i s hs).mpr hEq; rw [hst] at hret; cases hret
  rw [UInt32.lt_iff_toNat_lt, retired_gen_toNat]
  have hltSize := UInt32.toNat_lt_size s.gen; have hsize : UInt32.size = 4294967296 := rfl
  have hneNat : s.gen.toNat ≠ 4294967295 := fun heq => hneRet (UInt32.toNat_inj.mp (by rw [retired_gen_toNat]; exact heq))
  omega

theorem pool_wf_preserved : PoolWfPreservedSpec := by
  intro p op hwf
  cases op with
  | get _ _ => exact hwf
  | alloc tag payload =>
      simp only [step, poolAlloc]
      cases hfind : findFreeSlot p.slots with
      | none =>
          dsimp only; split
          · intro i s hs
            by_cases hlt : i < p.slots.length
            · rw [List.getElem?_append_left hlt] at hs; exact hwf i s hs
            · rw [List.getElem?_append_right (Nat.le_of_not_lt hlt)] at hs
              cases hidx : i - p.slots.length with
              | zero =>
                  rw [hidx] at hs; simp only [List.getElem?_cons_zero, Option.some.injEq] at hs; subst hs
                  exact ⟨fun h => (by cases h), fun h => (by cases h)⟩
              | succ _ => rw [hidx] at hs; simp at hs
          · exact hwf
      | some idx =>
          have ⟨sf, hsf, _, hltGen⟩ := findFreeSlot_spec p.slots idx hfind
          dsimp only; rw [hsf]; dsimp only
          have hne : sf.gen ≠ RETIRED_GEN := fun hEq => by rw [hEq, UInt32.lt_iff_toNat_lt] at hltGen; omega
          exact wf_set hwf (List.getElem?_eq_some_iff.mp hsf).1 ⟨fun h => (by cases h), fun h => False.elim (hne h)⟩
  | free h =>
      simp only [step, poolFree]
      cases hslot : p.slots[h.idx.toNat]? with
      | none => exact hwf
      | some target =>
          dsimp only; split; · exact hwf
          · split; · exact hwf
            · split; · exact hwf
              · exact wf_set hwf (List.getElem?_eq_some_iff.mp hslot).1 (bumpOrRetire_wf target.gen .free (by decide)).1
  | zap idx =>
      simp only [step, poolZap]
      cases hslot : p.slots[idx.toNat]? with
      | none => exact hwf
      | some target =>
          dsimp only; split; · exact hwf
          · exact wf_set hwf (List.getElem?_eq_some_iff.mp hslot).1 (bumpOrRetire_wf target.gen .zapped (by decide)).1
  | reclaim idx =>
      simp only [step, poolReclaim]
      cases hslot : p.slots[idx.toNat]? with
      | none => exact hwf
      | some target =>
          dsimp only; split; · exact hwf
          · split
            · exact wf_set hwf (List.getElem?_eq_some_iff.mp hslot).1 ⟨fun _ => rfl, fun _ => rfl⟩
            · rename_i hnotge
              have hne : target.gen ≠ RETIRED_GEN := fun hEq => hnotge (by rw [hEq]; exact UInt32.le_refl _)
              exact wf_set hwf (List.getElem?_eq_some_iff.mp hslot).1 ⟨fun h => (by cases h), fun h => False.elim (hne h)⟩

theorem pool_gen_monotone : PoolGenMonotoneSpec := by
  intro p op i s _hwf hs
  cases op with
  | get _ _ => exact ⟨s, hs, Nat.le_refl _⟩
  | alloc tag payload =>
      simp only [step, poolAlloc]
      cases hfind : findFreeSlot p.slots with
      | none =>
          dsimp only; split
          · rw [List.getElem?_append_left (List.getElem?_eq_some_iff.mp hs).1]; exact ⟨s, hs, Nat.le_refl _⟩
          · exact ⟨s, hs, Nat.le_refl _⟩
      | some idx =>
          dsimp only
          cases hslot : p.slots[idx]? with
          | none => exact ⟨s, hs, Nat.le_refl _⟩
          | some target => exact mono_set hslot hs (Nat.le_refl _)
  | free h =>
      simp only [step, poolFree]
      cases hslot : p.slots[h.idx.toNat]? with
      | none => exact ⟨s, hs, Nat.le_refl _⟩
      | some target =>
          dsimp only; split; · exact ⟨s, hs, Nat.le_refl _⟩
          · split; · exact ⟨s, hs, Nat.le_refl _⟩
            · split; · exact ⟨s, hs, Nat.le_refl _⟩
              · exact mono_set hslot hs (bumpOrRetire_wf target.gen .free (by decide)).2
  | zap idx =>
      simp only [step, poolZap]
      cases hslot : p.slots[idx.toNat]? with
      | none => exact ⟨s, hs, Nat.le_refl _⟩
      | some target =>
          dsimp only; split; · exact ⟨s, hs, Nat.le_refl _⟩
          · exact mono_set hslot hs (bumpOrRetire_wf target.gen .zapped (by decide)).2
  | reclaim idx =>
      simp only [step, poolReclaim]
      cases hslot : p.slots[idx.toNat]? with
      | none => exact ⟨s, hs, Nat.le_refl _⟩
      | some target =>
          dsimp only; split; · exact ⟨s, hs, Nat.le_refl _⟩
          · split
            · have hlt := UInt32.toNat_lt_size target.gen; have hsize : UInt32.size = 4294967296 := rfl
              have hret := retired_gen_toNat
              exact mono_set hslot hs (by dsimp only; omega)
            · exact mono_set hslot hs (Nat.le_refl _)

private theorem runOps_wf_and_monotone (ops : List PoolOp) :
    ∀ (p : PoolU32) (i : Nat) (s : SlotU32), PoolWF p → p.slots[i]? = some s →
      PoolWF (runOps p ops) ∧ ∃ s' : SlotU32, (runOps p ops).slots[i]? = some s' ∧ s.gen.toNat ≤ s'.gen.toNat := by
  induction ops with
  | nil => intro p i s hwf hs; exact ⟨hwf, s, hs, Nat.le_refl _⟩
  | cons op rest ih =>
      intro p i s hwf hs
      have hwf1 := pool_wf_preserved p op hwf
      have ⟨s1, hs1, hle1⟩ := pool_gen_monotone p op i s hwf hs
      have ⟨hwf2, s2, hs2, hle2⟩ := ih (step p op).pool i s1 hwf1 hs1
      exact ⟨hwf2, s2, hs2, Nat.le_trans hle1 hle2⟩

private theorem get_none_of_gen_lt (p : PoolU32) (h : HandleU32) (r : TagRange) (s : SlotU32)
    (hs : p.slots[h.idx.toNat]? = some s) (hlt : h.gen.toNat < s.gen.toNat) :
    isOkGet (poolGet p h r) = false := by
  unfold poolGet; rw [hs]; dsimp only; split; · rfl
  · have hne : (s.gen != h.gen) = true := bne_iff_ne.mpr fun hEq => by have := congrArg UInt32.toNat hEq; omega
    simp [hne, isOkGet]

theorem pool_zero_uaf_after_free : PoolZeroUafAfterFreeSpec := by
  intro p h r; unfold poolFree
  cases hslot : p.slots[h.idx.toNat]? with
  | none => simp [poolGet, hslot, isOkGet]
  | some s =>
      dsimp only
      by_cases hst : (s.state != .live)
      · simp only [hst, ↓reduceIte, poolGet, hslot, isOkGet]
      · simp only [hst, Bool.false_eq_true, ↓reduceIte]
        by_cases hgen : (s.gen != h.gen)
        · simp only [hgen, ↓reduceIte, poolGet, hslot, hst, Bool.false_eq_true, isOkGet]
        · simp only [hgen, Bool.false_eq_true, ↓reduceIte]
          by_cases htag : (s.tag != h.tag)
          · simp only [htag, ↓reduceIte, poolGet, hslot, hst, hgen, Bool.false_eq_true, Bool.true_or, isOkGet]
          · simp only [htag, Bool.false_eq_true, ↓reduceIte, poolGet]
            rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp hslot).1]
            dsimp only; unfold bumpOrRetire; split <;> simp [isOkGet]

theorem pool_zero_uaf_after_zap : PoolZeroUafAfterZapSpec := by
  intro p h r; unfold poolZap
  cases hslot : p.slots[h.idx.toNat]? with
  | none => simp [poolGet, hslot, isOkGet]
  | some s =>
      dsimp only
      by_cases hst : (s.state != .live)
      · simp only [hst, ↓reduceIte, poolGet, hslot, isOkGet]
      · simp only [hst, Bool.false_eq_true, ↓reduceIte, poolGet]
        rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp hslot).1]
        dsimp only; unfold bumpOrRetire; split <;> simp [isOkGet]

private theorem free_live_bumps (p : PoolU32) (h : HandleU32) (hwf : PoolWF p) (hlive : IsLive p h) :
    ∃ s1 : SlotU32, (poolFree p h).pool.slots[h.idx.toNat]? = some s1 ∧ h.gen.toNat < s1.gen.toNat ∧
      s1 = { state := (bumpOrRetire h.gen .free).1, gen := (bumpOrRetire h.gen .free).2, tag := 0, payload := 0 } := by
  rcases hlive with ⟨s, hs, hst, hgen, htag⟩
  have hgenLt := live_gen_lt_retired hwf hs hst
  unfold poolFree; rw [hs]
  simp only [hst, hgen, htag, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp hs).1]
  exact ⟨_, rfl, by rw [← hgen]; exact bumpOrRetire_strict s.gen .free hgenLt, rfl⟩

private theorem zap_live_bumps (p : PoolU32) (h : HandleU32) (hwf : PoolWF p) (hlive : IsLive p h) :
    ∃ s1 : SlotU32, (poolZap p h.idx).pool.slots[h.idx.toNat]? = some s1 ∧ h.gen.toNat < s1.gen.toNat := by
  rcases hlive with ⟨s, hs, hst, hgen, _⟩
  have hgenLt := live_gen_lt_retired hwf hs hst
  unfold poolZap; rw [hs]; simp only [hst, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp hs).1]
  exact ⟨_, rfl, by rw [← hgen]; exact bumpOrRetire_strict s.gen .zapped hgenLt⟩

theorem pool_retire_permanent : PoolRetirePermanentSpec := by
  intro p h ops hwf hlive hpen; dsimp only
  have ⟨s1, hs1, _, hEq1⟩ := free_live_bumps p h hwf hlive
  have hpenBump : bumpOrRetire h.gen .free = (.retired, RETIRED_GEN) := by rw [hpen]; unfold bumpOrRetire; simp
  have hst1 : s1.state = .retired := by rw [hEq1, hpenBump]
  have hgen1 : s1.gen = RETIRED_GEN := by rw [hEq1, hpenBump]
  have ⟨hwf2, s2, hs2, hle⟩ := runOps_wf_and_monotone ops (poolFree p h).pool h.idx.toNat s1 (pool_wf_preserved p (.free h) hwf) hs1
  have hgen2 : s2.gen = RETIRED_GEN := by
    apply UInt32.toNat_inj.mp
    have hltSize := UInt32.toNat_lt_size s2.gen; have hsize : UInt32.size = 4294967296 := rfl
    rw [hgen1, retired_gen_toNat] at hle; rw [retired_gen_toNat]; omega
  exact ⟨s1, s2, hs1, hst1, hgen1, hs2, (hwf2 h.idx.toNat s2 hs2).mpr hgen2, hgen2⟩

theorem pool_zero_aba_after_free : PoolZeroAbaAfterFreeSpec := by
  intro p h ops r hwf hlive
  have ⟨s1, hs1, hlt1, _⟩ := free_live_bumps p h hwf hlive
  have ⟨_, s2, hs2, hle⟩ := runOps_wf_and_monotone ops (poolFree p h).pool h.idx.toNat s1 (pool_wf_preserved p (.free h) hwf) hs1
  exact get_none_of_gen_lt (runOps (poolFree p h).pool ops) h r s2 hs2 (Nat.lt_of_lt_of_le hlt1 hle)

theorem pool_zero_aba_after_zap : PoolZeroAbaAfterZapSpec := by
  intro p h ops r hwf hlive
  have ⟨s1, hs1, hlt1⟩ := zap_live_bumps p h hwf hlive
  have ⟨_, s2, hs2, hle⟩ := runOps_wf_and_monotone ops (poolZap p h.idx).pool h.idx.toNat s1 (pool_wf_preserved p (.zap h.idx) hwf) hs1
  exact get_none_of_gen_lt (runOps (poolZap p h.idx).pool ops) h r s2 hs2 (Nat.lt_of_lt_of_le hlt1 hle)

theorem pool_tag_range_rejected : PoolTagRangeRejectedSpec := by
  intro p h r hnot; unfold poolGet
  cases hslot : p.slots[h.idx.toNat]? with
  | none => rfl
  | some s =>
      dsimp only; split; · rfl
      · split; · rfl
        · by_cases htag : s.tag = h.tag
          · simp [htag, hnot, isOkGet]
          · simp [bne_iff_ne.mpr htag, isOkGet]

theorem pool_u32_soundness : PoolU32Spec :=
  ⟨pool_wf_preserved, pool_gen_monotone, pool_zero_uaf_after_free, pool_zero_uaf_after_zap,
   pool_retire_permanent, pool_zero_aba_after_free, pool_zero_aba_after_zap, pool_tag_range_rejected⟩

end VuroModel
