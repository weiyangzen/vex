import Specs.Models.SandboxLeaseModel

/-!
# Soundness Proofs for `SandboxLeaseModel` (Gaps G01, G03, G04, G05, G06, G13)
-/

namespace VuroModel

open Specs.Models.SandboxLeaseModel

private theorem wasm_page_bytes_toNat : WASM_PAGE_BYTES.toNat = 65536 := rfl
private theorem wasm_max_pages_toNat : WASM_MAX_PAGES.toNat = 65536 := rfl

private theorem u64_sub_toNat {a b : UInt64} (hle : b ≤ a) :
    (a - b).toNat = a.toNat - b.toNat := by
  rw [UInt64.toNat_sub_of_le a b hle]

private theorem u64_add_no_wrap {a b lim : UInt64} (hale : a.toNat ≤ lim.toNat)
    (hble : b ≤ lim - a) :
    (a + b).toNat = a.toNat + b.toNat ∧ (a + b).toNat ≤ lim.toNat := by
  have haLeU : a ≤ lim := UInt64.le_iff_toNat_le.mpr hale
  have hbNat : b.toNat ≤ lim.toNat - a.toNat := by
    have h1 := UInt64.le_iff_toNat_le.mp hble
    rw [u64_sub_toNat haLeU] at h1
    exact h1
  have hlimSize := UInt64.toNat_lt_size lim
  have hsize : UInt64.size = 2 ^ 64 := rfl
  have hadd : (a + b).toNat = a.toNat + b.toNat := by
    rw [UInt64.toNat_add]
    exact Nat.mod_eq_of_lt (by omega)
  exact ⟨hadd, by omega⟩

private theorem mask7_lt_8 (bits : UInt8) : (bits &&& 0x07).toNat < 8 := by
  rw [UInt8.toNat_and]
  have h7 : (0x07 : UInt8).toNat = 2 ^ 3 - 1 := rfl
  rw [h7, Nat.and_two_pow_sub_one_eq_mod]
  omega

theorem sandbox_wf_preserved : SandboxWfPreservedSpec := by
  intro s op hwf
  rcases hwf with ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  have hcapEq : (if s.bufMaxPages ≤ WASM_MAX_PAGES then s.bufMaxPages else WASM_MAX_PAGES) = s.bufMaxPages := by
    have h := UInt64.le_iff_toNat_le.mpr hmaxP
    simp [h]
  cases op with
  | allocBytes bytes reclaimable =>
      simp only [step]
      by_cases hre : ((s.reentryMask &&& 0x02) != 0)
      · simp only [hre, ↓reduceIte]
        exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      · simp only [hre, Bool.false_eq_true, ↓reduceIte]
        by_cases hfit : bytes ≤ s.hardLimit - s.usedBytes
        · simp only [hfit, ↓reduceIte]
          have hused' := (u64_add_no_wrap hused hfit).2
          exact ⟨hm1, hm2, hm3, hused', Nat.zero_le _, hlim, hmask, hmaxP, hbufLen⟩
        · simp only [hfit, ↓reduceIte]
          by_cases hrec : (decide (s.reclaimRetries < MAX_RECLAIM_RETRIES) &&
              decide (bytes ≤ s.hardLimit - (s.usedBytes - if reclaimable ≤ s.usedBytes then reclaimable else s.usedBytes))) = true
          · simp only [hrec, ↓reduceIte]
            have hparts := (Bool.and_eq_true _ _).mp hrec
            have hltRet : s.reclaimRetries < MAX_RECLAIM_RETRIES := of_decide_eq_true hparts.1
            have hfit2 : bytes ≤ s.hardLimit - (s.usedBytes - if reclaimable ≤ s.usedBytes then reclaimable else s.usedBytes) :=
              of_decide_eq_true hparts.2
            have haLe : (s.usedBytes - if reclaimable ≤ s.usedBytes then reclaimable else s.usedBytes).toNat ≤ s.hardLimit.toNat := by
              by_cases hrl : reclaimable ≤ s.usedBytes
              · simp only [hrl, ↓reduceIte]
                rw [u64_sub_toNat hrl]
                omega
              · simp only [hrl, ↓reduceIte]
                rw [u64_sub_toNat (UInt64.le_refl s.usedBytes)]
                omega
            have hused' := (u64_add_no_wrap haLe hfit2).2
            exact ⟨hm1, hm2, hm3, hused', Nat.succ_le_of_lt hltRet, hlim, hmask, hmaxP, hbufLen⟩
          · simp only [hrec, Bool.false_eq_true, ↓reduceIte]
            have hret' : (if s.reclaimRetries < MAX_RECLAIM_RETRIES then s.reclaimRetries + 1 else MAX_RECLAIM_RETRIES) ≤ MAX_RECLAIM_RETRIES := by
              split <;> omega
            exact ⟨hm1, hm2, hm3, hused, hret', hlim, hmask, hmaxP, hbufLen⟩
  | freeBytes bytes =>
      simp only [step]
      have hused' : (if bytes ≤ s.usedBytes then s.usedBytes - bytes else 0).toNat ≤ s.hardLimit.toNat := by
        split
        · rename_i hle
          rw [u64_sub_toNat hle]
          omega
        · exact Nat.zero_le _
      exact ⟨hm1, hm2, hm3, hused', Nat.zero_le _, hlim, hmask, hmaxP, hbufLen⟩
  | accessPayload addr len =>
      simp only [step]
      split <;> exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  | requestInterrupt lvl =>
      simp only [step]
      exact ⟨hm1, hm2, hm3, hused, hret, Or.inr rfl, hmask, hmaxP, hbufLen⟩
  | clearInterrupt =>
      simp only [step]
      split
      · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      · exact ⟨hm1, hm2, hm3, hused, hret, Or.inl rfl, hmask, hmaxP, hbufLen⟩
  | enterCall =>
      simp only [step]
      split <;> exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  | exitCall =>
      simp only [step]
      split <;> exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  | pushTryFrame =>
      simp only [step]
      exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  | popTryFrame trySwallow =>
      simp only [step]
      split
      · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      · split <;> exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  | resetTermination =>
      simp only [step]
      split
      · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      · exact ⟨hm1, hm2, hm3, hused, hret, Or.inl rfl, hmask, hmaxP, hbufLen⟩
  | setReentryBits bits =>
      simp only [step]
      exact ⟨hm1, hm2, hm3, hused, hret, hlim, mask7_lt_8 bits, hmaxP, hbufLen⟩
  | acquireLease wantMut =>
      simp only [step]
      cases s.bufState with
      | detached | outOfBounds =>
          exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      | shared | immutable =>
          dsimp only
          split
          · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
          · split <;> exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      | attached | pinned =>
          dsimp only
          split <;> exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  | releaseLease =>
      simp only [step]
      split <;> exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
  | detachBuffer =>
      simp only [step]
      split
      · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      · cases s.bufState <;>
          exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, by
            first | exact hbufLen | exact Nat.zero_le _⟩
  | resizeBuffer newLen =>
      simp only [step]
      split
      · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      · cases s.bufState with
        | detached | immutable =>
            exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
        | attached | pinned | outOfBounds | shared =>
            dsimp only
            rw [hcapEq]
            by_cases hgt : newLen > s.bufMaxPages * WASM_PAGE_BYTES
            · simp only [hgt, ↓reduceIte]
              exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
            · simp only [hgt, ↓reduceIte]
              have hmul : (s.bufMaxPages * WASM_PAGE_BYTES).toNat =
                  s.bufMaxPages.toNat * WASM_PAGE_BYTES.toNat := by
                rw [UInt64.toNat_mul]
                apply Nat.mod_eq_of_lt
                rw [wasm_max_pages_toNat] at hmaxP
                rw [wasm_page_bytes_toNat]
                omega
              have hnewLe : newLen.toNat ≤ WASM_MAX_PAGES.toNat * WASM_PAGE_BYTES.toNat := by
                have hnot : ¬ (s.bufMaxPages * WASM_PAGE_BYTES < newLen) := hgt
                rw [UInt64.lt_iff_toNat_lt, hmul] at hnot
                have hmulLe := Nat.mul_le_mul_right WASM_PAGE_BYTES.toNat hmaxP
                omega
              exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hnewLe⟩
  | wasmGrow deltaPages =>
      simp only [step]
      split
      · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
      · split
        · exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
        · cases s.bufState with
          | detached | immutable =>
              exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩
          | attached | pinned | outOfBounds | shared =>
              dsimp only
              rw [hcapEq]
              by_cases hok : (decide (s.bufByteLen / WASM_PAGE_BYTES ≤ s.bufMaxPages) &&
                  decide (deltaPages ≤ s.bufMaxPages - s.bufByteLen / WASM_PAGE_BYTES)) = true
              · simp only [hok, ↓reduceIte]
                have hparts := (Bool.and_eq_true _ _).mp hok
                have hcurLe : s.bufByteLen / WASM_PAGE_BYTES ≤ s.bufMaxPages :=
                  of_decide_eq_true hparts.1
                have hdeltaLe : deltaPages ≤ s.bufMaxPages - s.bufByteLen / WASM_PAGE_BYTES :=
                  of_decide_eq_true hparts.2
                have hpagesLe : (s.bufByteLen / WASM_PAGE_BYTES + deltaPages).toNat ≤ WASM_MAX_PAGES.toNat :=
                  Nat.le_trans (u64_add_no_wrap (UInt64.le_iff_toNat_le.mp hcurLe) hdeltaLe).2 hmaxP
                have hbytesLe : ((s.bufByteLen / WASM_PAGE_BYTES + deltaPages) * WASM_PAGE_BYTES).toNat ≤
                    WASM_MAX_PAGES.toNat * WASM_PAGE_BYTES.toNat := by
                  rw [UInt64.toNat_mul]
                  have hlt : (s.bufByteLen / WASM_PAGE_BYTES + deltaPages).toNat * WASM_PAGE_BYTES.toNat < 2 ^ 64 := by
                    rw [wasm_max_pages_toNat] at hpagesLe
                    rw [wasm_page_bytes_toNat]
                    omega
                  rw [Nat.mod_eq_of_lt hlt]
                  exact Nat.mul_le_mul_right _ hpagesLe
                exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbytesLe⟩
              · simp only [hok, Bool.false_eq_true, ↓reduceIte]
                exact ⟨hm1, hm2, hm3, hused, hret, hlim, hmask, hmaxP, hbufLen⟩

theorem quota_rollback : QuotaRollbackSpec := by
  intro s bytes reclaimable hqe
  simp only [step] at hqe ⊢
  by_cases hre : ((s.reentryMask &&& 0x02) != 0)
  · simp [hre] at hqe
  · simp only [hre, Bool.false_eq_true, ↓reduceIte] at hqe ⊢
    by_cases hfit : bytes ≤ s.hardLimit - s.usedBytes
    · simp only [hfit, ↓reduceIte] at hqe
      split at hqe <;> cases hqe
    · simp only [hfit, ↓reduceIte] at hqe ⊢
      by_cases hrec : (decide (s.reclaimRetries < MAX_RECLAIM_RETRIES) &&
          decide (bytes ≤ s.hardLimit - (s.usedBytes - if reclaimable ≤ s.usedBytes then reclaimable else s.usedBytes))) = true
      · simp [hrec] at hqe
      · simp [hrec]

theorem guard_page_disjoint : GuardPageDisjointSpec := by
  intro s addr len hwf hlt
  rcases hwf with ⟨_, _, hm3, _, _, _, _, _, _⟩
  simp only [step]
  have hnotge : ¬ (addr ≥ s.payloadStart) := by
    intro hge
    have := UInt64.le_iff_toNat_le.mp hge
    omega
  simp [hnotge]

theorem leases_guard_mutations : LeasesGuardMutationsSpec := by
  intro s newLen deltaPages hpos
  refine ⟨?_, ?_, ?_⟩
  · simp [step, hpos]
  · simp [step, hpos]
  · intro hmask
    simp [step, hmask, hpos]

theorem shared_forbids_mut_borrow : SharedForbidsMutBorrowSpec := by
  intro s hsh
  simp [step, hsh]

theorem zero_len_immediate_disposal : ZeroLenImmediateDisposalSpec := by
  intro s wantMut hzero
  simp only [step]
  cases s.bufState <;> simp [hzero]
  · cases wantMut <;> simp
  · cases wantMut <;> simp

theorem termination_non_swallowable : TerminationNonSwallowableSpec := by
  intro s trySwallow hterm hdepth
  have hpos : s.callDepth > 0 := hdepth
  refine ⟨?_, ?_, ?_⟩
  · simp only [step]
    split
    · exact hterm
    · split <;> exact hterm
  · simp [step, hterm]
  · simp [step, hpos, hterm]

theorem wasm_grow_no_overflow : WasmGrowNoOverflowSpec := by
  intro s deltaPages hwf
  exact (sandbox_wf_preserved s (.wasmGrow deltaPages) hwf).2.2.2.2.2.2.2.2

theorem interrupt_lattice : InterruptLatticeSpec := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro l; exact Nat.le_refl _
  · intro a b c h1 h2; exact Nat.le_trans h1 h2
  · intro a b; cases a <;> cases b <;> simp [InterruptLevel.le, InterruptLevel.rank]
  · exact Nat.zero_le 1
  · exact Nat.le_succ 1

theorem sandbox_lease_soundness : SandboxLeaseSpec :=
  ⟨sandbox_wf_preserved,
   quota_rollback,
   guard_page_disjoint,
   leases_guard_mutations,
   shared_forbids_mut_borrow,
   zero_len_immediate_disposal,
   termination_non_swallowable,
   wasm_grow_no_overflow,
   interrupt_lattice⟩

end VuroModel
