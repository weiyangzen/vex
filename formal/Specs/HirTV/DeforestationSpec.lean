/-!
# VURO HIR Translation Validation Spec 1 — Deforestation Pass (`DeforestationSpec`)

Formalizes executable and relational semantics for `VuroHIR` stream/table
deforestation on `Table<Body>`:
1. Multi-pass un-fused `.where(pred).update(upd)` (Pass 1: indexed selection
   materialization, Pass 2: mapped update over selected rows, Pass 3: indexed
   writeback) vs single-pass zero-allocation `fusedWhereUpdate`.
2. Multi-pass un-fused `.where(pred).map(proj).sum()` (`filter` + `map` +
   `foldl`) vs single-pass accumulator `fusedWhereMapSum`.
3. Adjacent pipeline fusion: `.where(pred).update(upd)` followed by
   `.where(pred).map(proj).sum()` fused into a single traversal
   `fusedUpdateThenSum` when `upd` preserves `pred` (`∀ r, pred (upd r) = pred r`,
   e.g. `mass ≥ minMass` across `x := x + vx * dtScaled`).
4. Decidable witness checker `checkDeforestationWitness` verified sound in
   `VuroHirTV.DeforestationProof`.
-/

namespace Specs.HirTV.DeforestationSpec

/-- Concrete row schema for `Table<Body>` deforestation witnesses. -/
structure BodyRow where
  x    : Int
  vx   : Int
  mass : Int
  deriving Repr, DecidableEq

/-- Predicate checking `mass ≥ minMass` (for `minMass = 1`, equivalent to `mass > 0`). -/
def massPred (minMass : Int) (r : BodyRow) : Bool :=
  decide (r.mass ≥ minMass)

/-- Scaled integer Euler position update `x := x + vx * dtScaled` preserving `mass`. -/
def stepBody (dtScaled : Int) (r : BodyRow) : BodyRow :=
  { r with x := r.x + r.vx * dtScaled }

/-- Canonical scalar projection `x` for `.map(...).sum()` reduction. -/
def projX (r : BodyRow) : Int :=
  r.x

/-! ### 1. Multi-Pass Un-Fused vs Single-Pass Fused `.where(pred).update(upd)` -/

/-- Un-fused Pass 1: materialize `(index, row)` entries satisfying `pred`. -/
def selectIndexed (pred : BodyRow → Bool) (idx : Nat) :
    List BodyRow → List (Nat × BodyRow)
  | [] => []
  | r :: rs =>
      if pred r then
        (idx, r) :: selectIndexed pred (idx + 1) rs
      else
        selectIndexed pred (idx + 1) rs

/-- Un-fused Pass 2: apply `upd` across the materialized selection buffer. -/
def applySelected (upd : BodyRow → BodyRow) (sel : List (Nat × BodyRow)) :
    List (Nat × BodyRow) :=
  sel.map (fun p => (p.1, upd p.2))

/-- Un-fused Pass 3: scatter updated rows back into the base table by index. -/
def writebackLoop (idx : Nat) :
    List BodyRow → List (Nat × BodyRow) → List BodyRow
  | [], _ => []
  | r :: rs, [] => r :: rs
  | r :: rs, (j, r') :: rest =>
      if idx == j then
        r' :: writebackLoop (idx + 1) rs rest
      else
        r :: writebackLoop (idx + 1) rs ((j, r') :: rest)

/-- Multi-pass un-fused `.where(pred).update(upd)` semantics. -/
def unfusedWhereUpdate (pred : BodyRow → Bool) (upd : BodyRow → BodyRow)
    (rows : List BodyRow) : List BodyRow :=
  writebackLoop 0 rows (applySelected upd (selectIndexed pred 0 rows))

/-- Single-pass zero-allocation fused `.where(pred).update(upd)` semantics. -/
def fusedWhereUpdate (pred : BodyRow → Bool) (upd : BodyRow → BodyRow) :
    List BodyRow → List BodyRow
  | [] => []
  | r :: rs =>
      (if pred r then upd r else r) :: fusedWhereUpdate pred upd rs

/-! ### 2. Multi-Pass Un-Fused vs Single-Pass Fused `.where(pred).map(proj).sum()` -/

/-- Multi-pass un-fused `.where(pred).map(proj).sum()` allocating intermediate lists. -/
def unfusedWhereMapSum (pred : BodyRow → Bool) (proj : BodyRow → Int)
    (rows : List BodyRow) : Int :=
  ((rows.filter pred).map proj).foldl (· + ·) 0

/-- Tail-recursive single-pass accumulator loop for fused filter-map-sum. -/
def fusedWhereMapSumLoop (pred : BodyRow → Bool) (proj : BodyRow → Int)
    (acc : Int) : List BodyRow → Int
  | [] => acc
  | r :: rs =>
      let acc' := if pred r then acc + proj r else acc
      fusedWhereMapSumLoop pred proj acc' rs

/-- Single-pass zero-allocation fused `.where(pred).map(proj).sum()`. -/
def fusedWhereMapSum (pred : BodyRow → Bool) (proj : BodyRow → Int)
    (rows : List BodyRow) : Int :=
  fusedWhereMapSumLoop pred proj 0 rows

/-! ### 3. Adjacent Pipeline Fusion: `.where(p).update(u)` + `.where(p).map(m).sum()` -/

/-- Un-fused sequential execution of `.where(p).update(u)` followed by `.where(p).map(m).sum()`. -/
def unfusedUpdateThenSum (pred : BodyRow → Bool) (upd : BodyRow → BodyRow)
    (proj : BodyRow → Int) (rows : List BodyRow) : List BodyRow × Int :=
  let rows' := unfusedWhereUpdate pred upd rows
  (rows', unfusedWhereMapSum pred proj rows')

/-- Single-loop fused traversal computing updated rows and filtered sum in one pass. -/
def fusedUpdateThenSumLoop (pred : BodyRow → Bool) (upd : BodyRow → BodyRow)
    (proj : BodyRow → Int) (acc : Int) : List BodyRow → List BodyRow × Int
  | [] => ([], acc)
  | r :: rs =>
      if pred r then
        let r' := upd r
        let (rs', total) := fusedUpdateThenSumLoop pred upd proj (acc + proj r') rs
        (r' :: rs', total)
      else
        let (rs', total) := fusedUpdateThenSumLoop pred upd proj acc rs
        (r :: rs', total)

/-- Single-pass adjacent fusion of update and filter-map-sum. -/
def fusedUpdateThenSum (pred : BodyRow → Bool) (upd : BodyRow → BodyRow)
    (proj : BodyRow → Int) (rows : List BodyRow) : List BodyRow × Int :=
  fusedUpdateThenSumLoop pred upd proj 0 rows

/-! ### 4. Decidable Translation Validation Witness Checker -/

/-- Witness payload emitted by `VuroHIR` deforestation pass (`schema_version = 1`). -/
structure DeforestationWitness where
  elemCount       : Nat
  dtScaled        : Int
  predMinMass     : Int
  rows            : List BodyRow
  fusedSinglePass : Bool
  preservesOrder  : Bool
  pureEffect      : Bool
  expectedSum     : Option Int := none
  deriving Repr, DecidableEq

/-- Decidable translation-validation witness check for `VuroHIR` deforestation. -/
def checkDeforestationWitness (w : DeforestationWitness) : Bool :=
  let pred := massPred w.predMinMass
  let upd  := stepBody w.dtScaled
  let flagsOk := w.fusedSinglePass && w.preservesOrder && w.pureEffect
  let updEq := fusedWhereUpdate pred upd w.rows == unfusedWhereUpdate pred upd w.rows
  let sumEq := fusedWhereMapSum pred projX w.rows == unfusedWhereMapSum pred projX w.rows
  let fusedPair := fusedUpdateThenSum pred upd projX w.rows
  let unfusedPair := unfusedUpdateThenSum pred upd projX w.rows
  let pipeEq := fusedPair == unfusedPair
  let expOk := match w.expectedSum with
    | none => true
    | some s => fusedPair.2 == s
  flagsOk && updEq && sumEq && pipeEq && expOk

/-! ### 5. Formal Safety & Semantic Equivalence Specifications -/

/-- Single-pass `fusedWhereUpdate` equals 3-pass `unfusedWhereUpdate` on all inputs. -/
def FusedWhereUpdateEquivSpec : Prop :=
  ∀ (pred : BodyRow → Bool) (upd : BodyRow → BodyRow) (rows : List BodyRow),
    fusedWhereUpdate pred upd rows = unfusedWhereUpdate pred upd rows

/-- Fused update preserves exact table row count. -/
def FusedWhereUpdateLengthSpec : Prop :=
  ∀ (pred : BodyRow → Bool) (upd : BodyRow → BodyRow) (rows : List BodyRow),
    (fusedWhereUpdate pred upd rows).length = rows.length

/-- Fused update applies `upd` at every matching row's exact index. -/
def FusedWhereUpdateMatchedSpec : Prop :=
  ∀ (pred : BodyRow → Bool) (upd : BodyRow → BodyRow) (rows : List BodyRow)
    (i : Nat) (r : BodyRow),
    rows[i]? = some r → pred r = true →
    (fusedWhereUpdate pred upd rows)[i]? = some (upd r)

/-- Fused update leaves every non-matching row unmodified in its original index. -/
def FusedWhereUpdateUnmatchedSpec : Prop :=
  ∀ (pred : BodyRow → Bool) (upd : BodyRow → BodyRow) (rows : List BodyRow)
    (i : Nat) (r : BodyRow),
    rows[i]? = some r → pred r = false →
    (fusedWhereUpdate pred upd rows)[i]? = some r

/-- Single-pass `fusedWhereMapSum` equals allocating `unfusedWhereMapSum` on all inputs. -/
def FusedWhereMapSumEquivSpec : Prop :=
  ∀ (pred : BodyRow → Bool) (proj : BodyRow → Int) (rows : List BodyRow),
    fusedWhereMapSum pred proj rows = unfusedWhereMapSum pred proj rows

/-- Fused filter-map-sum is a monoid homomorphism over table concatenation. -/
def FusedWhereMapSumAppendSpec : Prop :=
  ∀ (pred : BodyRow → Bool) (proj : BodyRow → Int) (xs ys : List BodyRow),
    fusedWhereMapSum pred proj (xs ++ ys) =
      fusedWhereMapSum pred proj xs + fusedWhereMapSum pred proj ys

/-- Adjacent single-loop update+sum equals sequential update then sum when `upd` preserves `pred`. -/
def FusedUpdateThenSumEquivSpec : Prop :=
  ∀ (pred : BodyRow → Bool) (upd : BodyRow → BodyRow) (proj : BodyRow → Int)
    (rows : List BodyRow),
    (∀ r : BodyRow, pred (upd r) = pred r) →
    fusedUpdateThenSum pred upd proj rows = unfusedUpdateThenSum pred upd proj rows

/-- Euler position update `stepBody` preserves `massPred` for all parameters. -/
def MassPredStepBodyInvariantSpec : Prop :=
  ∀ (minMass dtScaled : Int) (r : BodyRow),
    massPred minMass (stepBody dtScaled r) = massPred minMass r

/-- Soundness of the executable deforestation witness checker. -/
def DeforestationCheckerSoundSpec : Prop :=
  ∀ w : DeforestationWitness,
    checkDeforestationWitness w = true →
    w.fusedSinglePass = true ∧
    w.preservesOrder = true ∧
    w.pureEffect = true ∧
    fusedWhereUpdate (massPred w.predMinMass) (stepBody w.dtScaled) w.rows =
      unfusedWhereUpdate (massPred w.predMinMass) (stepBody w.dtScaled) w.rows ∧
    fusedWhereMapSum (massPred w.predMinMass) projX w.rows =
      unfusedWhereMapSum (massPred w.predMinMass) projX w.rows ∧
    fusedUpdateThenSum (massPred w.predMinMass) (stepBody w.dtScaled) projX w.rows =
      unfusedUpdateThenSum (massPred w.predMinMass) (stepBody w.dtScaled) projX w.rows ∧
    (∀ s : Int, w.expectedSum = some s →
      (fusedUpdateThenSum (massPred w.predMinMass) (stepBody w.dtScaled) projX w.rows).2 = s)

/-- Master formal contract for the `VuroHIR` Deforestation pass. -/
def DeforestationSpec : Prop :=
  FusedWhereUpdateEquivSpec ∧
  FusedWhereUpdateLengthSpec ∧
  FusedWhereUpdateMatchedSpec ∧
  FusedWhereUpdateUnmatchedSpec ∧
  FusedWhereMapSumEquivSpec ∧
  FusedWhereMapSumAppendSpec ∧
  FusedUpdateThenSumEquivSpec ∧
  MassPredStepBodyInvariantSpec ∧
  DeforestationCheckerSoundSpec

end Specs.HirTV.DeforestationSpec
