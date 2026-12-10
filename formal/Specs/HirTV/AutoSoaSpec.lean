/-!
# VURO HIR Translation Validation Spec 2 — Auto-SoA Columnar Transform (`AutoSoaSpec`)

Formalizes executable and relational semantics for `VuroHIR` automatic
Array-of-Structs (AoS) to 64-byte-aligned Structure-of-Arrays (SoA) lowering:
1. Generic rectangular table transposition `aosToSoa` / `soaToAos` on
   `List (List Int)` tables of uniform width `k > 0`.
2. Exact cell-level column projection `colGet` vs row-field lookup `rowField`.
3. Column-wise in-place transformation `soaUpdateCol` vs row-wise
   `aosUpdateField`.
4. Overflow-free 64-bit subtraction/shift bounds check
   `boundsCheckShift (off len bufLen shift : UInt64)` preventing `len * 2^shift`
   or `off + byteLen` wraparound in release builds.
5. Decidable witness checker `checkAutoSoaWitness` verified sound in
   `VuroHirTV.AutoSoaProof`.
-/

namespace Specs.HirTV.AutoSoaSpec

/-- Required SIMD / cache-line column alignment in bytes (`64`). -/
def COL_ALIGN_BYTES : Nat := 64

/-- Predicate stating `rows` is a well-formed rectangular AoS table of width `k > 0`. -/
def IsRectangular (k : Nat) (rows : List (List Int)) : Prop :=
  k > 0 ∧ ∀ r ∈ rows, r.length = k

/-- Decidable check for `IsRectangular k rows`. -/
def isRectangularBool (k : Nat) (rows : List (List Int)) : Bool :=
  decide (k > 0) && rows.all (fun r => r.length == k)

/-- Predicate stating `cols` is a well-formed non-empty rectangular SoA table (`k` cols × `n` rows). -/
def IsRectangularSoA (k n : Nat) (cols : List (List Int)) : Prop :=
  k > 0 ∧ n > 0 ∧ cols.length = k ∧ ∀ col ∈ cols, col.length = n

/-! ### 1. AoS <-> SoA Transposition, Projection, and Column Update -/

/-- Extract column `c` across all rows of an AoS table. -/
def extractCol (rows : List (List Int)) (c : Nat) : List Int :=
  rows.map (fun r => r.getD c 0)

/-- Transpose a rectangular AoS table (`n` rows × `k` fields) into `k` SoA columns. -/
def aosToSoa (rows : List (List Int)) : List (List Int) :=
  match rows with
  | [] => []
  | r0 :: _ => (List.range r0.length).map (extractCol rows)

/-- Transpose an SoA table (`k` columns × `n` rows) back into AoS row layout. -/
def soaToAos (cols : List (List Int)) : List (List Int) :=
  match cols with
  | [] => []
  | c0 :: _ =>
      (List.range c0.length).map (fun i => cols.map (fun col => col.getD i 0))

/-- Safe column-major lookup `cols[c][i]`. -/
def colGet (cols : List (List Int)) (c i : Nat) : Option Int :=
  (cols[c]?).bind (fun col => col[i]?)

/-- Safe row-major lookup `rows[i][c]`. -/
def rowField (rows : List (List Int)) (i c : Nat) : Option Int :=
  (rows[i]?).bind (fun row => row[c]?)

/-- Apply scalar update `f` across column `c` of an SoA table. -/
def soaUpdateCol (cols : List (List Int)) (c : Nat) (f : Int → Int) : List (List Int) :=
  cols.mapIdx (fun idx col => if idx == c then col.map f else col)

/-- Apply scalar update `f` to field `c` of every row in an AoS table. -/
def aosUpdateField (rows : List (List Int)) (c : Nat) (f : Int → Int) : List (List Int) :=
  rows.map (fun r => r.mapIdx (fun idx v => if idx == c then f v else v))

/-! ### 2. Power-of-2 Field Widths & Overflow-Free Shift Bounds Check -/

/-- Map valid power-of-2 scalar/vector lane byte widths (`1, 2, 4, 8, 16`) to shift exponents. -/
def widthShift : Nat → Option UInt64
  | 1  => some 0
  | 2  => some 1
  | 4  => some 2
  | 8  => some 3
  | 16 => some 4
  | _  => none

/-- Check whether `w` is a valid power-of-2 field width dividing `64`-byte column alignment. -/
def isValidFieldWidth (w : Nat) : Bool :=
  (widthShift w).isSome

/-- Overflow-free 64-bit subtraction/shift bounds check for `off + len * 2^shift ≤ bufLen`. -/
def boundsCheckShift (off len bufLen shift : UInt64) : Bool :=
  decide (shift < 64) && decide (off ≤ bufLen) && decide (len ≤ ((bufLen - off) >>> shift))

/-! ### 3. Decidable Translation Validation Witness Checker -/

/-- Witness payload emitted by `VuroHIR` Auto-SoA pass (`schema_version = 1`). -/
structure AutoSoaWitness where
  structName      : String
  colAlign        : Nat
  fieldWidths     : List Nat
  rows            : List (List Int)
  orderPreserving : Bool
  deriving Repr, DecidableEq

/-- Exhaustively verify cell-level `colGet` vs `rowField` agreement on a witness table. -/
def checkAllProjections (k : Nat) (rows : List (List Int)) (cols : List (List Int)) : Bool :=
  (List.range k).all fun c =>
    (List.range rows.length).all fun i =>
      colGet cols c i == rowField rows i c

/-- Verify every column's 64-byte-aligned backing buffer passes `boundsCheckShift`. -/
def checkColumnBounds (widths : List Nat) (rowCount : Nat) : Bool :=
  widths.all fun w =>
    match widthShift w with
    | none => false
    | some sh =>
        let byteNeed := rowCount * w
        let alignedBytes := ((byteNeed + 63) / 64) * 64
        boundsCheckShift 0 (UInt64.ofNat rowCount) (UInt64.ofNat alignedBytes) sh

/-- Decidable translation-validation witness check for `VuroHIR` Auto-SoA lowering. -/
def checkAutoSoaWitness (w : AutoSoaWitness) : Bool :=
  let k := w.fieldWidths.length
  let alignOk := w.colAlign == COL_ALIGN_BYTES
  let widthsOk := !w.fieldWidths.isEmpty && w.fieldWidths.all isValidFieldWidth
  let rectOk := isRectangularBool k w.rows
  let cols := aosToSoa w.rows
  let rtOk := soaToAos cols == w.rows
  let projOk := checkAllProjections k w.rows cols
  let boundsOk := checkColumnBounds w.fieldWidths w.rows.length
  alignOk && w.orderPreserving && widthsOk && rectOk && rtOk && projOk && boundsOk

/-! ### 4. Formal Safety & Semantic Equivalence Specifications -/

/-- Round-trip AoS -> SoA -> AoS is the exact identity on rectangular tables. -/
def SoaAosRoundtripSpec : Prop :=
  ∀ (k : Nat) (rows : List (List Int)),
    IsRectangular k rows → soaToAos (aosToSoa rows) = rows

/-- Round-trip SoA -> AoS -> SoA is the exact identity on non-empty rectangular SoA tables. -/
def AosSoaRoundtripSpec : Prop :=
  ∀ (k n : Nat) (cols : List (List Int)),
    IsRectangularSoA k n cols → aosToSoa (soaToAos cols) = cols

/-- Column projection after `aosToSoa` agrees identically with AoS row-field access. -/
def SoaColProjectionEquivSpec : Prop :=
  ∀ (k : Nat) (rows : List (List Int)) (c i : Nat),
    IsRectangular k rows → colGet (aosToSoa rows) c i = rowField rows i c

/-- Column-wise SoA update commutes with `aosToSoa` transposition. -/
def SoaUpdateCommutesSpec : Prop :=
  ∀ (k : Nat) (rows : List (List Int)) (c : Nat) (f : Int → Int),
    IsRectangular k rows →
    aosToSoa (aosUpdateField rows c f) = soaUpdateCol (aosToSoa rows) c f

/-- Column-wise update followed by `soaToAos` equals direct row-wise AoS field update. -/
def SoaUpdateEquivSpec : Prop :=
  ∀ (k : Nat) (rows : List (List Int)) (c : Nat) (f : Int → Int),
    IsRectangular k rows →
    soaToAos (soaUpdateCol (aosToSoa rows) c f) = aosUpdateField rows c f

/-- `boundsCheckShift` implies exact infinite-precision mathematical byte bounds with zero wraparound. -/
def BoundsCheckShiftNoWrapSpec : Prop :=
  ∀ (off len bufLen shift : UInt64),
    boundsCheckShift off len bufLen shift = true →
    off.toNat + len.toNat * (2 ^ shift.toNat) ≤ bufLen.toNat

/-- Complete characterization of `boundsCheckShift` in infinite-precision arithmetic. -/
def BoundsCheckShiftIffSpec : Prop :=
  ∀ (off len bufLen shift : UInt64),
    boundsCheckShift off len bufLen shift = true ↔
      shift.toNat < 64 ∧ off.toNat + len.toNat * (2 ^ shift.toNat) ≤ bufLen.toNat

/-- Every valid field width is an exact power of 2 dividing `64`-byte column alignment. -/
def ValidFieldWidthDivides64Spec : Prop :=
  ∀ (w : Nat) (s : UInt64),
    widthShift w = some s →
    w = 2 ^ s.toNat ∧ COL_ALIGN_BYTES % w = 0 ∧ s.toNat < 64

/-- Soundness of the executable Auto-SoA witness checker. -/
def AutoSoaCheckerSoundSpec : Prop :=
  ∀ w : AutoSoaWitness,
    checkAutoSoaWitness w = true →
    w.colAlign = COL_ALIGN_BYTES ∧
    w.orderPreserving = true ∧
    IsRectangular w.fieldWidths.length w.rows ∧
    soaToAos (aosToSoa w.rows) = w.rows ∧
    (∀ c i : Nat, colGet (aosToSoa w.rows) c i = rowField w.rows i c)

/-- Every column produced by `aosToSoa` has exact length equal to `rows.length`. -/
def SoaColumnLengthUniformSpec : Prop :=
  ∀ (k : Nat) (rows : List (List Int)),
    IsRectangular k rows → ∀ col ∈ aosToSoa rows, col.length = rows.length

/-- `boundsCheckShift` rejects any shift exponent `≥ 64` and rejects 64-bit `len * 2^shift` wraparound. -/
def BoundsCheckShiftRejectsOverflowSpec : Prop :=
  (∀ (off len bufLen shift : UInt64), 64 ≤ shift.toNat →
    boundsCheckShift off len bufLen shift = false) ∧
  boundsCheckShift 0 0x2000000000000001 64 3 = false

/-- Master formal contract for the `VuroHIR` Auto-SoA pass. -/
def AutoSoaSpec : Prop :=
  SoaAosRoundtripSpec ∧
  AosSoaRoundtripSpec ∧
  SoaColumnLengthUniformSpec ∧
  SoaColProjectionEquivSpec ∧
  SoaUpdateCommutesSpec ∧
  SoaUpdateEquivSpec ∧
  BoundsCheckShiftNoWrapSpec ∧
  BoundsCheckShiftIffSpec ∧
  BoundsCheckShiftRejectsOverflowSpec ∧
  ValidFieldWidthDivides64Spec ∧
  AutoSoaCheckerSoundSpec

end Specs.HirTV.AutoSoaSpec
