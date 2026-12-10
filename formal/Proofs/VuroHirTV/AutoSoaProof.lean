import Specs.HirTV.AutoSoaSpec

/-! # Soundness Proofs for `VuroHIR` Auto-SoA Columnar Transform (`plt#PLT-013`) -/

namespace VuroHirTV

open Specs.HirTV.AutoSoaSpec

private theorem extractCol_length (rows : List (List Int)) (c : Nat) :
    (extractCol rows c).length = rows.length := by
  simp [extractCol]

private theorem getD_eq_getElem_of_lt {α : Type} (xs : List α) (i : Nat) (d : α)
    (hi : i < xs.length) : xs.getD i d = xs[i] := by
  simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi]

private theorem aosToSoa_length_cons (r0 : List Int) (rs : List (List Int)) :
    (aosToSoa (r0 :: rs)).length = r0.length := by
  simp [aosToSoa]

private theorem aosToSoa_getElem_cons (r0 : List Int) (rs : List (List Int))
    (c : Nat) (hc : c < (aosToSoa (r0 :: rs)).length) :
    (aosToSoa (r0 :: rs))[c] = extractCol (r0 :: rs) c := by
  simp [aosToSoa]

/-- AoS -> SoA -> AoS round-trip is the exact identity on every rectangular table. -/
theorem soa_aos_roundtrip : SoaAosRoundtripSpec := by
  intro k rows ⟨hkpos, hrect⟩
  cases rows with
  | nil => rfl
  | cons r0 rs =>
      have hr0len : r0.length = k := hrect r0 (List.Mem.head _)
      have hcolsLen : (aosToSoa (r0 :: rs)).length = k := by
        rw [aosToSoa_length_cons, hr0len]
      cases hcols : aosToSoa (r0 :: rs) with
      | nil =>
          have h0 : (aosToSoa (r0 :: rs)).length = 0 := by rw [hcols]; rfl
          omega
      | cons c0 cs =>
          have hc0Eq : c0 = (aosToSoa (r0 :: rs))[0]'(by rw [hcolsLen]; exact hkpos) := by
            simp [hcols]
          have hc0Len : c0.length = (r0 :: rs).length := by
            rw [hc0Eq, aosToSoa_getElem_cons, extractCol_length]
          unfold soaToAos
          refine List.ext_getElem ?_ ?_
          · simp [hc0Len]
          · intro i hi1 hi2
            simp only [List.getElem_map, List.getElem_range]
            have hrowLen : ((r0 :: rs)[i]'hi2).length = k :=
              hrect ((r0 :: rs)[i]'hi2) (List.getElem_mem hi2)
            refine List.ext_getElem ?_ ?_
            · have hlen : (c0 :: cs).length = k := by rw [← hcols, hcolsLen]
              simp only [List.length_map, hrowLen]
              exact hlen
            · intro c hc1 hc2
              have hcK : c < k := by rw [hrowLen] at hc2; exact hc2
              have hcCols : c < (c0 :: cs).length := by
                rw [← hcols, hcolsLen]; exact hcK
              simp only [List.getElem_map]
              have hcolEq : (c0 :: cs)[c]'hcCols = extractCol (r0 :: rs) c := by
                have htmp : (c0 :: cs)[c]'hcCols =
                    (aosToSoa (r0 :: rs))[c]'(by rw [hcolsLen]; exact hcK) := by
                  simp [hcols]
                rw [htmp, aosToSoa_getElem_cons]
              rw [hcolEq]
              rw [getD_eq_getElem_of_lt _ i 0 (by rw [extractCol_length]; exact hi2)]
              simp only [extractCol, List.getElem_map]
              exact getD_eq_getElem_of_lt _ c 0 hc2

/-- SoA -> AoS -> SoA round-trip is the exact identity on every non-empty rectangular SoA table. -/
theorem aos_soa_roundtrip : AosSoaRoundtripSpec := by
  intro k n cols ⟨hkpos, hnpos, hlen, hcolLen⟩
  cases cols with
  | nil => simp at hlen; omega
  | cons c0 cs =>
      have hc0Len : c0.length = n := hcolLen c0 (List.Mem.head _)
      have haosLen : (soaToAos (c0 :: cs)).length = n := by
        simp [soaToAos, hc0Len]
      cases haos : soaToAos (c0 :: cs) with
      | nil =>
          have h0 : (soaToAos (c0 :: cs)).length = 0 := by rw [haos]; rfl
          omega
      | cons r0 rs =>
          have hr0Eq : r0 = (soaToAos (c0 :: cs))[0]'(by rw [haosLen]; exact hnpos) := by
            simp [haos]
          have hr0Len : r0.length = k := by
            rw [hr0Eq]
            simp only [soaToAos, List.getElem_map, List.getElem_range, List.length_map]
            exact hlen
          unfold aosToSoa
          refine List.ext_getElem ?_ ?_
          · simp [hr0Len, hlen]
          · intro c hc1 hc2
            have hcK : c < k := by rw [hlen] at hc2; exact hc2
            simp only [List.getElem_map, List.getElem_range]
            have htargetLen : ((c0 :: cs)[c]'hc2).length = n :=
              hcolLen ((c0 :: cs)[c]'hc2) (List.getElem_mem hc2)
            refine List.ext_getElem ?_ ?_
            · rw [extractCol_length, ← haos, haosLen, htargetLen]
            · intro i hi1 hi2
              have hiN : i < n := by rw [htargetLen] at hi2; exact hi2
              have hiAos : i < (r0 :: rs).length := by
                rw [← haos, haosLen]; exact hiN
              simp only [extractCol, List.getElem_map]
              have hrowEq : (r0 :: rs)[i]'hiAos =
                  (c0 :: cs).map (fun col => col.getD i 0) := by
                have htmp : (r0 :: rs)[i]'hiAos =
                    (soaToAos (c0 :: cs))[i]'(by rw [haosLen]; exact hiN) := by
                  simp [haos]
                rw [htmp]
                simp [soaToAos]
              rw [hrowEq]
              rw [getD_eq_getElem_of_lt _ c 0 (by simp only [List.length_map]; rw [hlen]; exact hcK)]
              simp only [List.getElem_map]
              exact getD_eq_getElem_of_lt _ i 0 hi2

/-- Every column emitted by `aosToSoa` has exact length equal to `rows.length`. -/
theorem soa_column_length_uniform : SoaColumnLengthUniformSpec := by
  intro k rows _ col hmem
  cases rows with
  | nil => simp [aosToSoa] at hmem
  | cons r0 rs =>
      unfold aosToSoa at hmem
      rcases List.mem_map.mp hmem with ⟨c, _, rfl⟩
      exact extractCol_length (r0 :: rs) c

/-- Column projection `colGet` on `aosToSoa rows` agrees identically with `rowField rows`. -/
theorem soa_col_projection_equiv : SoaColProjectionEquivSpec := by
  intro k rows c i ⟨_, hrect⟩
  cases rows with
  | nil => simp [aosToSoa, colGet, rowField]
  | cons r0 rs =>
      have hr0len : r0.length = k := hrect r0 (List.Mem.head _)
      unfold colGet rowField
      by_cases hc : c < k
      · have hcCols : c < (aosToSoa (r0 :: rs)).length := by
          rw [aosToSoa_length_cons, hr0len]; exact hc
        rw [List.getElem?_eq_getElem hcCols, aosToSoa_getElem_cons]
        by_cases hi : i < (r0 :: rs).length
        · have hiCol : i < (extractCol (r0 :: rs) c).length := by
            rw [extractCol_length]; exact hi
          rw [List.getElem?_eq_getElem hi, Option.bind_some, Option.bind_some]
          rw [List.getElem?_eq_getElem hiCol]
          have hrowLen : ((r0 :: rs)[i]'hi).length = k :=
            hrect ((r0 :: rs)[i]'hi) (List.getElem_mem hi)
          have hcRow : c < ((r0 :: rs)[i]'hi).length := by rw [hrowLen]; exact hc
          rw [List.getElem?_eq_getElem hcRow]
          simp only [extractCol, List.getElem_map]
          exact congrArg some (getD_eq_getElem_of_lt _ c 0 hcRow)
        · have hiGe : (r0 :: rs).length ≤ i := Nat.le_of_not_lt hi
          rw [List.getElem?_eq_none hiGe, Option.bind_none, Option.bind_some]
          rw [List.getElem?_eq_none (by rw [extractCol_length]; exact hiGe)]
      · have hcGe : k ≤ c := Nat.le_of_not_lt hc
        rw [List.getElem?_eq_none (by rw [aosToSoa_length_cons, hr0len]; exact hcGe)]
        simp only [Option.bind_none]
        cases hrow : (r0 :: rs)[i]? with
        | none => rfl
        | some r =>
            have hmem : r ∈ (r0 :: rs) := List.mem_of_getElem? hrow
            have hrlen : r.length = k := hrect r hmem
            simp [List.getElem?_eq_none (by omega : r.length ≤ c)]

private theorem aosToSoa_cons_eq (r0 : List Int) (rs : List (List Int)) :
    aosToSoa (r0 :: rs) = (List.range r0.length).map (extractCol (r0 :: rs)) := rfl

private theorem aosToSoa_aosUpdateField_eq (r0 : List Int) (rs : List (List Int))
    (c : Nat) (f : Int → Int) :
    aosToSoa (aosUpdateField (r0 :: rs) c f) =
      (List.range r0.length).map (extractCol (aosUpdateField (r0 :: rs) c f)) := by
  have hlen : (r0.mapIdx (fun idx v => if idx == c then f v else v)).length = r0.length :=
    List.length_mapIdx
  change (List.range (r0.mapIdx (fun idx v => if idx == c then f v else v)).length).map
      (extractCol (aosUpdateField (r0 :: rs) c f)) = _
  rw [hlen]

/-- Column-wise SoA update commutes with `aosToSoa` transposition. -/
theorem soa_update_commutes : SoaUpdateCommutesSpec := by
  intro k rows c f ⟨_, hrect⟩
  cases rows with
  | nil => rfl
  | cons r0 rs =>
      have hr0len : r0.length = k := hrect r0 (List.Mem.head _)
      rw [aosToSoa_aosUpdateField_eq, aosToSoa_cons_eq]
      unfold soaUpdateCol
      refine List.ext_getElem ?_ ?_
      · simp
      · intro j hj1 hj2
        simp only [List.getElem_map, List.getElem_range, List.getElem_mapIdx]
        have hjK : j < k := by simp only [List.length_map, List.length_range] at hj1; omega
        refine List.ext_getElem ?_ ?_
        · by_cases hjc : j == c <;> simp [extractCol, aosUpdateField, hjc]
        · intro i hi1 hi2
          have hiRows : i < (r0 :: rs).length := by
            simp only [extractCol, aosUpdateField, List.length_map] at hi1; exact hi1
          have hrowLen : ((r0 :: rs)[i]'hiRows).length = k :=
            hrect ((r0 :: rs)[i]'hiRows) (List.getElem_mem hiRows)
          have hjRow : j < ((r0 :: rs)[i]'hiRows).length := by rw [hrowLen]; exact hjK
          by_cases hjc : (j == c) = true
          · simp only [hjc, ↓reduceIte, extractCol, aosUpdateField, List.getElem_map]
            rw [getD_eq_getElem_of_lt _ j 0 (by simp only [List.length_mapIdx]; exact hjRow)]
            simp only [List.getElem_mapIdx, hjc, ↓reduceIte]
            rw [getD_eq_getElem_of_lt _ j 0 hjRow]
          · have hjcF : (j == c) = false := Bool.eq_false_iff.mpr hjc
            simp only [hjcF, Bool.false_eq_true, ↓reduceIte, extractCol, aosUpdateField, List.getElem_map]
            rw [getD_eq_getElem_of_lt _ j 0 (by simp only [List.length_mapIdx]; exact hjRow)]
            simp only [List.getElem_mapIdx, hjcF, Bool.false_eq_true, ↓reduceIte]
            rw [getD_eq_getElem_of_lt _ j 0 hjRow]

private theorem aosUpdateField_rectangular (k : Nat) (rows : List (List Int))
    (c : Nat) (f : Int → Int) (hrect : IsRectangular k rows) :
    IsRectangular k (aosUpdateField rows c f) := by
  refine ⟨hrect.1, ?_⟩
  intro r hr
  unfold aosUpdateField at hr
  rcases List.mem_map.mp hr with ⟨r0, hr0mem, rfl⟩
  simp [hrect.2 r0 hr0mem]

/-- Column-wise update in SoA layout followed by `soaToAos` equals AoS row-field update. -/
theorem soa_update_equiv : SoaUpdateEquivSpec := by
  intro k rows c f hrect
  rw [← soa_update_commutes k rows c f hrect]
  exact soa_aos_roundtrip k (aosUpdateField rows c f) (aosUpdateField_rectangular k rows c f hrect)

/-- Complete infinite-precision characterization of `boundsCheckShift`. -/
theorem bounds_check_shift_iff : BoundsCheckShiftIffSpec := by
  intro off len bufLen shift
  unfold boundsCheckShift
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · intro ⟨⟨hsh, hoff⟩, hlen⟩
    have hshNat : shift.toNat < 64 := UInt64.lt_iff_toNat_lt.mp hsh
    have hoffNat : off.toNat ≤ bufLen.toNat := UInt64.le_iff_toNat_le.mp hoff
    have hlenNat := UInt64.le_iff_toNat_le.mp hlen
    rw [UInt64.toNat_shiftRight, UInt64.toNat_sub_of_le bufLen off hoff] at hlenNat
    have hmod : shift.toNat % 64 = shift.toNat := Nat.mod_eq_of_lt hshNat
    rw [hmod, Nat.shiftRight_eq_div_pow] at hlenNat
    have hmul := (Nat.le_div_iff_mul_le (Nat.two_pow_pos shift.toNat)).mp hlenNat
    exact ⟨hshNat, by omega⟩
  · intro ⟨hshNat, hbound⟩
    have hsh : shift < 64 := UInt64.lt_iff_toNat_lt.mpr hshNat
    have hoff : off ≤ bufLen := UInt64.le_iff_toNat_le.mpr (by omega)
    have hmul : len.toNat * 2 ^ shift.toNat ≤ bufLen.toNat - off.toNat := by omega
    have hdiv : len.toNat ≤ (bufLen.toNat - off.toNat) / 2 ^ shift.toNat :=
      (Nat.le_div_iff_mul_le (Nat.two_pow_pos shift.toNat)).mpr hmul
    have hlen : len ≤ (bufLen - off) >>> shift := by
      apply UInt64.le_iff_toNat_le.mpr
      rw [UInt64.toNat_shiftRight, UInt64.toNat_sub_of_le bufLen off hoff]
      rw [Nat.mod_eq_of_lt hshNat, Nat.shiftRight_eq_div_pow]
      exact hdiv
    exact ⟨⟨hsh, hoff⟩, hlen⟩

/-- Overflow-free subtraction/shift bounds check implies exact infinite-precision bounds. -/
theorem bounds_check_shift_no_wrap : BoundsCheckShiftNoWrapSpec := by
  intro off len bufLen shift hok
  exact ((bounds_check_shift_iff off len bufLen shift).mp hok).2

/-- `boundsCheckShift` rejects invalid shift exponents `≥ 64` and rejects 64-bit multiplication wraparound. -/
theorem bounds_check_shift_rejects_overflow : BoundsCheckShiftRejectsOverflowSpec := by
  refine ⟨?_, by decide⟩
  intro off len bufLen shift hsh
  cases h : boundsCheckShift off len bufLen shift with
  | false => rfl
  | true =>
      have hlt := ((bounds_check_shift_iff off len bufLen shift).mp h).1
      omega

/-- Every valid field width is a power of 2 dividing `64`-byte column alignment. -/
theorem valid_field_width_divides_64 : ValidFieldWidthDivides64Spec := by
  intro w s hs
  unfold widthShift at hs
  split at hs <;> cases hs <;> decide

private theorem isRectangularBool_sound (k : Nat) (rows : List (List Int))
    (h : isRectangularBool k rows = true) : IsRectangular k rows := by
  unfold isRectangularBool at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, beq_iff_eq] at h
  exact ⟨h.1, h.2⟩

/-- Acceptance by `checkAutoSoaWitness` implies alignment, rectangularity, round-trip, and projection equivalence. -/
theorem auto_soa_checker_sound : AutoSoaCheckerSoundSpec := by
  intro w hchk
  unfold checkAutoSoaWitness at hchk
  simp only [Bool.and_eq_true] at hchk
  have halign : w.colAlign = COL_ALIGN_BYTES := eq_of_beq hchk.1.1.1.1.1.1
  have hord : w.orderPreserving = true := hchk.1.1.1.1.1.2
  have hrect : IsRectangular w.fieldWidths.length w.rows :=
    isRectangularBool_sound w.fieldWidths.length w.rows hchk.1.1.1.2
  exact ⟨halign, hord, hrect,
    soa_aos_roundtrip w.fieldWidths.length w.rows hrect,
    fun c i => soa_col_projection_equiv w.fieldWidths.length w.rows c i hrect⟩

/-- Master soundness theorem for the `VuroHIR` Auto-SoA columnar pass. -/
theorem auto_soa_soundness : AutoSoaSpec :=
  ⟨soa_aos_roundtrip,
   aos_soa_roundtrip,
   soa_column_length_uniform,
   soa_col_projection_equiv,
   soa_update_commutes,
   soa_update_equiv,
   bounds_check_shift_no_wrap,
   bounds_check_shift_iff,
   bounds_check_shift_rejects_overflow,
   valid_field_width_divides_64,
   auto_soa_checker_sound⟩

end VuroHirTV
