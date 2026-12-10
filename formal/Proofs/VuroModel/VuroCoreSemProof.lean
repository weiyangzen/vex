import Specs.Models.VuroCoreSemModel

/-! # Soundness Proofs for `VuroCoreSemModel` (Gaps G07, G08, G09, G11 + AoS/SoA) -/

namespace VuroModel
open Specs.Models.VuroCoreSemModel

private theorem elemWidth_pos (k : TypedArrayKind) : 0 < (elemWidth k).toNat := by cases k <;> decide

theorem typed_array_no_wrap : TypedArrayNoWrapSpec := by
  intro k off len buf
  have hwpos := elemWidth_pos k
  unfold validateTypedArrayView
  constructor
  · intro hok
    by_cases hmod : (off % elemWidth k != 0)
    · simp [hmod] at hok
    · simp only [hmod, Bool.false_eq_true, ↓reduceIte] at hok
      by_cases hoff : off > buf
      · simp [hoff] at hok
      · simp only [hoff, ↓reduceIte] at hok
        by_cases hlen : len > (buf - off) / elemWidth k
        · simp [hlen] at hok
        · have hmodEq : off.toNat % (elemWidth k).toNat = 0 := by
            have h0 : off % elemWidth k = 0 := by simpa [bne] using hmod
            have := congrArg UInt64.toNat h0; rw [UInt64.toNat_mod] at this; exact this
          have hoffLe : off ≤ buf := UInt64.le_iff_toNat_le.mpr (by
            have hnot : ¬ (buf < off) := hoff; rw [UInt64.lt_iff_toNat_lt] at hnot; omega)
          have hlenLe : len ≤ (buf - off) / elemWidth k := UInt64.le_iff_toNat_le.mpr (by
            have hnot : ¬ ((buf - off) / elemWidth k < len) := hlen; rw [UInt64.lt_iff_toNat_lt] at hnot; omega)
          have hlenNat := UInt64.le_iff_toNat_le.mp hlenLe
          rw [UInt64.toNat_div, UInt64.toNat_sub_of_le buf off hoffLe] at hlenNat
          have hmul := (Nat.le_div_iff_mul_le hwpos).mp hlenNat
          have hoffNat := UInt64.le_iff_toNat_le.mp hoffLe
          exact ⟨hmodEq, by omega⟩
  · intro ⟨hmodEq, hbound⟩
    have hmodFalse : (off % elemWidth k != 0) = false :=
      bne_eq_false_iff_eq.mpr (UInt64.toNat_inj.mp (by rw [UInt64.toNat_mod]; exact hmodEq))
    have hoffLe : off ≤ buf := UInt64.le_iff_toNat_le.mpr (by omega)
    have hoffNotGt : ¬ (off > buf) := fun h => by have := UInt64.lt_iff_toNat_lt.mp h; omega
    have hlenNotGt : ¬ (len > (buf - off) / elemWidth k) := fun h => by
      have hlt := UInt64.lt_iff_toNat_lt.mp h
      rw [UInt64.toNat_div, UInt64.toNat_sub_of_le buf off hoffLe] at hlt
      have hle : len.toNat ≤ (buf.toNat - off.toNat) / (elemWidth k).toNat :=
        (Nat.le_div_iff_mul_le hwpos).mpr (by omega)
      omega
    simp [hmodFalse, hoffNotGt, hlenNotGt]

theorem to_uint8_clamp_sound : ToUint8ClampSpec := by
  refine ⟨?_, by decide, by decide, by decide, by decide, by decide, by decide⟩
  intro x hnan; unfold toUint8Clamp; unfold F64Bits.isNaN at hnan; simp [hnan]

theorem double_to_int32_total : DoubleToInt32TotalSpec := by
  refine ⟨?_, rfl, rfl, rfl, rfl⟩
  intro x hnan; unfold F64Bits.isNaN at hnan
  have hexp : (x.expBits == 2047) = true := ((Bool.and_eq_true _ _).mp hnan).1
  unfold doubleToInt32; simp [hexp]

private theorem int64_bounds (x : Int64) : -9223372036854775808 ≤ x.toInt ∧ x.toInt ≤ 9223372036854775807 := by
  have h1 := x.le_toInt; have h2 := x.toInt_le
  rw [Int64.toInt_maxValue] at h2; omega

private theorem bmod64_id (z : Int) (hlo : -9223372036854775808 ≤ z) (hhi : z ≤ 9223372036854775807) :
    z.bmod (2 ^ 64) = z := by
  simp only [Int.bmod]; split <;> omega

private theorem tdiv_in_i64_range (a b : Int64) (hb : b ≠ 0) (hnot : ¬ (a = Int64.minValue ∧ b = -1)) :
    -9223372036854775808 ≤ a.toInt.tdiv b.toInt ∧ a.toInt.tdiv b.toInt ≤ 9223372036854775807 := by
  have ⟨halo, hahi⟩ := int64_bounds a; have ⟨hblo, hbhi⟩ := int64_bounds b
  have hbne : b.toInt ≠ 0 := fun h0 => hb (Int64.toInt_inj.mp h0)
  by_cases hb1 : b.toInt = 1
  · rw [hb1, Int.tdiv_one]; exact ⟨halo, hahi⟩
  · by_cases hbm1 : b.toInt = -1
    · have hane : a.toInt ≠ -9223372036854775808 := fun hmin => hnot
        ⟨Int64.toInt_inj.mp (by rw [Int64.toInt_minValue]; omega),
         Int64.toInt_inj.mp (by have : (-1 : Int64).toInt = -1 := rfl; omega)⟩
      rw [hbm1, Int.tdiv_neg, Int.tdiv_one]; omega
    · have habsB : 2 ≤ b.toInt.natAbs := by omega
      have habsQ : (a.toInt.tdiv b.toInt).natAbs ≤ 4611686018427387904 := by
        rw [Int.natAbs_tdiv]; change a.toInt.natAbs / b.toInt.natAbs ≤ 4611686018427387904
        have h1 := Nat.div_le_div_left (a := a.toInt.natAbs) habsB (by decide); omega
      omega

theorem checked_div_i64_safe : CheckedDivI64SafeSpec := by
  refine ⟨fun a => by simp [checkedDivI64], rfl, ?_⟩
  intro a b hb hnot
  have hnotOv : (a == Int64.minValue && b == -1) = false := by
    cases ha : (a == Int64.minValue) <;> cases hbm1 : (b == -1) <;> try simp
    exact False.elim (hnot ⟨eq_of_beq ha, eq_of_beq hbm1⟩)
  refine ⟨by simp [checkedDivI64, beq_false_of_ne hb, hnotOv], ?_⟩
  rw [Int64.toInt_div]
  have ⟨hlo, hhi⟩ := tdiv_in_i64_range a b hb hnot
  exact bmod64_id (a.toInt.tdiv b.toInt) hlo hhi

private theorem u64_mask_lt (y mask : UInt64) (k : Nat) (hmask : mask.toNat = 2 ^ k - 1) :
    (y &&& mask).toNat < 2 ^ k := by
  rw [UInt64.toNat_and, hmask, Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_lt _ (Nat.two_pow_pos k)

theorem masked_shift_bound : MaskedShiftBoundSpec := by
  intro y w
  cases w with
  | w8  => exact u64_mask_lt y 7 3 rfl
  | w16 => exact u64_mask_lt y 15 4 rfl
  | w32 => exact u64_mask_lt y 31 5 rfl
  | w64 => exact u64_mask_lt y 63 6 rfl

theorem float_sign_and_nan : FloatSignAndNanSpec :=
  ⟨fun x hnan => by simp [F64Bits.ieeeEq, hnan], rfl, by decide⟩

private theorem stepAfterValue_depth (st : JsonState) (b : UInt8) (hle : st.stack.length ≤ st.maxDepth) :
    (stepAfterValue st b).stack.length ≤ st.maxDepth := by
  cases hstk : st.stack with
  | nil => simp only [stepAfterValue, hstk]; split <;> exact Nat.zero_le _
  | cons top rest =>
      rw [hstk, List.length_cons] at hle; simp only [stepAfterValue, hstk]
      split; · simpa using hle
      · split; · cases top <;> simpa using hle
        · split; · cases top <;> (dsimp only; first | simpa using hle | omega)
          · split; · cases top <;> (dsimp only; first | simpa using hle | omega)
            · simpa using hle

private theorem startValue_depth (st : JsonState) (b : UInt8) (hle : st.stack.length ≤ st.maxDepth) :
    (startValue st b).stack.length ≤ st.maxDepth := by
  unfold startValue
  repeat (first | exact hle | (simp only [List.length_cons]; omega) | split)

private theorem jsonStepByte_depth (st : JsonState) (b : UInt8) (hle : st.stack.length ≤ st.maxDepth) :
    (jsonStepByte st b).stack.length ≤ st.maxDepth := by
  cases hmode : st.mode with
  | err _ => simp [jsonStepByte, hmode, hle]
  | expectCommaOrClose => simp only [jsonStepByte, hmode]; exact stepAfterValue_depth st b hle
  | expectArrValOrClose =>
      simp only [jsonStepByte, hmode]; split; · exact hle
      · split
        · cases hstk : st.stack with
          | nil => dsimp only; exact Nat.zero_le _
          | cons top _ => cases top with | obj => rw [hstk] at hle; exact hle | arr => rw [hstk, List.length_cons] at hle; dsimp only; omega
        · exact startValue_depth st b hle
  | expectObjKeyOrClose =>
      simp only [jsonStepByte, hmode]; split; · exact hle
      · split
        · cases hstk : st.stack with
          | nil => dsimp only; exact Nat.zero_le _
          | cons top _ => cases top with | arr => rw [hstk] at hle; exact hle | obj => rw [hstk, List.length_cons] at hle; dsimp only; omega
        · split <;> exact hle
  | inUnicode _ _ _ _ =>
      simp only [jsonStepByte, hmode]
      cases hexDigitVal b with | none => exact hle | some _ => dsimp only; repeat (first | exact hle | split)
  | inNumber phase =>
      simp only [jsonStepByte, hmode]
      cases phase <;> (dsimp only; repeat (first | exact hle | exact stepAfterValue_depth st b hle | split))
  | inLiteral rem =>
      simp only [jsonStepByte, hmode]
      cases rem with | nil => exact hle | cons _ rest => cases rest <;> (dsimp only; split <;> exact hle)
  | done | expectValue | expectObjKey | expectColon | inString _ | inEscape _ | expectLowBackslash _ | expectLowU _ =>
      simp only [jsonStepByte, hmode]
      repeat (first | exact hle | exact startValue_depth st b hle | split)

private theorem jsonStepByte_maxDepth (st : JsonState) (b : UInt8) :
    (jsonStepByte st b).maxDepth = st.maxDepth := by
  have hstart : ∀ s : JsonState, (startValue s b).maxDepth = s.maxDepth := by
    intro s; unfold startValue; repeat (first | rfl | split)
  have hafter : ∀ s : JsonState, (stepAfterValue s b).maxDepth = s.maxDepth := by
    intro s; unfold stepAfterValue
    cases s.stack with
    | nil => dsimp only; split <;> rfl
    | cons top _ => cases top <;> (dsimp only; repeat (first | rfl | split))
  cases hmode : st.mode with
  | err _ => simp [jsonStepByte, hmode]
  | expectCommaOrClose => simp only [jsonStepByte, hmode]; exact hafter st
  | expectArrValOrClose | expectObjKeyOrClose =>
      simp only [jsonStepByte, hmode]
      split; · rfl
      · split
        · cases st.stack with | nil => rfl | cons top _ => cases top <;> rfl
        · first | exact hstart st | (split <;> rfl)
  | inUnicode _ _ _ _ =>
      simp only [jsonStepByte, hmode]
      cases hexDigitVal b with | none => rfl | some _ => dsimp only; repeat (first | rfl | split)
  | inNumber phase =>
      simp only [jsonStepByte, hmode]
      cases phase <;> (dsimp only; repeat (first | rfl | exact hafter st | split))
  | inLiteral rem =>
      simp only [jsonStepByte, hmode]
      cases rem with | nil => rfl | cons _ rest => cases rest <;> (dsimp only; split <;> rfl)
  | done | expectValue | expectObjKey | expectColon | inString _ | inEscape _ | expectLowBackslash _ | expectLowU _ =>
      simp only [jsonStepByte, hmode]; repeat (first | rfl | exact hstart st | split)

theorem json_depth_bounded : JsonDepthBoundedSpec := by
  intro st bytes
  induction bytes generalizing st with
  | nil => intro hle; exact hle
  | cons b _ ih =>
      intro hle; simp only [jsonRunBytes]
      have h1 := jsonStepByte_depth st b hle
      have hmd := jsonStepByte_maxDepth st b
      rw [← hmd] at h1; have h2 := ih (jsonStepByte st b) h1; rw [hmd] at h2; exact h2

theorem json_security_rejection : JsonSecurityRejectionSpec :=
  ⟨fun _ _ _ _ hlt => by simp [jsonStepByte, hlt],
   fun _ _ _ _ hne => by simp [jsonStepByte, beq_false_of_ne hne],
   fun _ _ _ hdig => by simp [jsonStepByte, hdig],
   fun _ _ _ hws => by simp [jsonStepByte, hws]⟩

theorem string_hash_nonzero : StringHashNonZeroSpec := by
  intro seed bytes; unfold stringHashSeeded; dsimp only
  split; · decide
  · rename_i hne; intro hEq; exact hne (beq_iff_eq.mpr hEq)

private theorem soa_roundtrip : ∀ rows : AoSTable, soaToAos (aosToSoa rows) = rows
  | [] => rfl
  | r :: rest => by simp only [aosToSoa, soaToAos, soaToAosAux]; exact congrArg (r :: ·) (soa_roundtrip rest)

private theorem aos_soa_step_eq (dt : Int64) :
    ∀ rows : AoSTable, aosToSoa (rows.map (stepRow dt)) = stepSoA dt (aosToSoa rows)
  | [] => rfl
  | r :: rest => by
      have ih := aos_soa_step_eq dt rest
      simp only [List.map_cons, aosToSoa, stepSoA, stepVelCol] at ih ⊢
      rw [ih]; cases hact : r.active <;> simp [stepRow, hact]

private theorem aos_soa_reduce_eq : ∀ rows : AoSTable, reduceSoA (aosToSoa rows) = reduceAoS rows
  | [] => rfl
  | r :: rest => by
      simp only [aosToSoa, reduceSoA, reduceSoAAux, reduceAoS]
      exact congrArg ((if r.active then r.vel else 0) + ·) (aos_soa_reduce_eq rest)

theorem aos_soa_equiv : AosSoaEquivSpec :=
  ⟨soa_roundtrip, aos_soa_step_eq, aos_soa_reduce_eq,
   fun dt rows => by rw [← aos_soa_step_eq dt rows, aos_soa_reduce_eq]⟩

theorem vuro_core_sem_soundness : VuroCoreSemSpec :=
  ⟨typed_array_no_wrap, to_uint8_clamp_sound, double_to_int32_total, checked_div_i64_safe,
   masked_shift_bound, float_sign_and_nan, json_depth_bounded, json_security_rejection,
   string_hash_nonzero, aos_soa_equiv⟩

end VuroModel
