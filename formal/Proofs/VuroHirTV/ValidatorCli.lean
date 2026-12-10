import Lean.Data.Json
import Specs.HirTV.DeforestationSpec
import Specs.HirTV.AutoSoaSpec
import Specs.HirTV.Perceus30BitSpec

/-!
# VURO HIR Executable Translation Validator (`vuro_hir_tv`)

Validates JSON witnesses emitted by `VuroHIR` optimization passes against the
Lean 4 decidable checkers proved sound in `VuroHirTV.hir_passes_sound`:
- `vuro_hir_tv --check <witness.json>`
  Parses a `schema_version = 1` `HirPassWitness` JSON document, dispatches on
  `pass_kind ∈ {"deforestation", "auto_soa", "perceus_30bit"}`, runs the proved
  checker, prints `TV_PASS: <module>::<fn_name> [<pass_kind>]` (exit `0`) or
  `TV_FAIL: ...` (exit `1`).
- `vuro_hir_tv --self-test`
  Runs built-in positive and adversarial tampered JSON witnesses across all 3
  passes and top-level envelope checks, asserting valid witnesses pass and
  tampered witnesses fail.
-/

namespace VuroHirTV.ValidatorCli

open Lean
open Specs.HirTV

/-! ### Strict JSON Field Helpers -/

private def reqNat (j : Json) (k : String) : Except String Nat :=
  match j.getObjValAs? Nat k with
  | .ok v => .ok v
  | .error e => .error s!"missing or invalid nat field '{k}': {e}"

private def reqInt (j : Json) (k : String) : Except String Int :=
  match j.getObjValAs? Int k with
  | .ok v => .ok v
  | .error e => .error s!"missing or invalid int field '{k}': {e}"

private def reqBool (j : Json) (k : String) : Except String Bool :=
  match j.getObjValAs? Bool k with
  | .ok v => .ok v
  | .error e => .error s!"missing or invalid bool field '{k}': {e}"

private def reqStr (j : Json) (k : String) : Except String String :=
  match j.getObjValAs? String k with
  | .ok v => .ok v
  | .error e => .error s!"missing or invalid string field '{k}': {e}"

private def reqNonEmptyStr (j : Json) (k : String) : Except String String := do
  let s ← reqStr j k
  if s.isEmpty then
    .error s!"field '{k}' must be non-empty"
  else
    .ok s

private def reqObj (j : Json) (k : String) : Except String Json :=
  match j.getObjVal? k with
  | .ok v =>
      match v with
      | .obj _ => .ok v
      | _ => .error s!"field '{k}' must be a JSON object"
  | .error e => .error s!"missing object field '{k}': {e}"

private def reqArr (j : Json) (k : String) : Except String (Array Json) :=
  match j.getObjVal? k with
  | .ok (.arr xs) => .ok xs
  | .ok _ => .error s!"field '{k}' must be a JSON array"
  | .error e => .error s!"missing array field '{k}': {e}"

/-! ### Pass Payload Parsers -/

private def parseBodyRow (j : Json) : Except String DeforestationSpec.BodyRow := do
  let x ← reqInt j "x"
  let vx ← reqInt j "vx"
  let mass ← reqInt j "mass"
  .ok { x := x, vx := vx, mass := mass }

private def parseDeforestation (j : Json) : Except String DeforestationSpec.DeforestationWitness := do
  let elemCount ← reqNat j "elem_count"
  let dtScaled ← reqInt j "dt_scaled"
  let predMinMass ← reqInt j "pred_min_mass"
  let rawRows ← reqArr j "rows"
  let mut rows : Array DeforestationSpec.BodyRow := #[]
  for item in rawRows do
    let r ← parseBodyRow item
    rows := rows.push r
  let fusedSinglePass ← reqBool j "fused_single_pass"
  let preservesOrder ← reqBool j "preserves_order"
  let pureEffect ← reqBool j "pure_effect"
  let expectedSum : Option Int ←
    match j.getObjVal? "expected_sum" with
    | .error _ => .ok none
    | .ok .null => .ok none
    | .ok v =>
        match fromJson? (α := Int) v with
        | .ok s => .ok (some s)
        | .error e => .error s!"invalid optional int field 'expected_sum': {e}"
  .ok { elemCount := elemCount
      , dtScaled := dtScaled
      , predMinMass := predMinMass
      , rows := rows.toList
      , fusedSinglePass := fusedSinglePass
      , preservesOrder := preservesOrder
      , pureEffect := pureEffect
      , expectedSum := expectedSum }

private def parseNatList (arr : Array Json) (ctx : String) : Except String (List Nat) := do
  let mut out : Array Nat := #[]
  for item in arr do
    match fromJson? (α := Nat) item with
    | .ok v => out := out.push v
    | .error e => throw s!"invalid nat element in '{ctx}': {e}"
  .ok out.toList

private def parseIntList (arr : Array Json) (ctx : String) : Except String (List Int) := do
  let mut out : Array Int := #[]
  for item in arr do
    match fromJson? (α := Int) item with
    | .ok v => out := out.push v
    | .error e => throw s!"invalid int element in '{ctx}': {e}"
  .ok out.toList

private def parseAutoSoa (j : Json) : Except String AutoSoaSpec.AutoSoaWitness := do
  let structName ← reqNonEmptyStr j "struct_name"
  let colAlign ← reqNat j "col_align"
  let rawWidths ← reqArr j "field_widths"
  let fieldWidths ← parseNatList rawWidths "field_widths"
  let rawRows ← reqArr j "rows"
  let mut rows : Array (List Int) := #[]
  for item in rawRows do
    match item with
    | .arr cells =>
        let r ← parseIntList cells "rows[]"
        rows := rows.push r
    | _ => throw "each element of 'rows' must be an integer array"
  let orderPreserving ← reqBool j "order_preserving"
  .ok { structName := structName
      , colAlign := colAlign
      , fieldWidths := fieldWidths
      , rows := rows.toList
      , orderPreserving := orderPreserving }

private def parsePerceusOp (s : String) : Except String Perceus30BitSpec.PerceusOp :=
  match s with
  | "dup_local"         => .ok .dupLocal
  | "drop_local"        => .ok .dropLocal
  | "drop_reuse_local"  => .ok .dropReuseLocal
  | "promote_atomic"    => .ok .promoteAtomic
  | "dup_atomic"        => .ok .dupAtomic
  | "drop_atomic"       => .ok .dropAtomic
  | "drop_reuse_atomic" => .ok .dropReuseAtomic
  | "alloc_reused"      => .ok (.allocReused 64 0)
  | other               => .error s!"unknown perceus_30bit op '{other}'"

private def parsePerceus30Bit (j : Json) : Except String Perceus30BitSpec.Perceus30BitWitness := do
  let initialRc ← reqInt j "initial_rc"
  let rawOps ← reqArr j "ops"
  let mut ops : Array Perceus30BitSpec.PerceusOp := #[]
  for item in rawOps do
    match fromJson? (α := String) item with
    | .ok s =>
        let op ← parsePerceusOp s
        ops := ops.push op
    | .error e => throw s!"invalid op string in 'ops': {e}"
  let stickyThreshold ← reqInt j "sticky_threshold"
  let reuseOnlyWhenUnique ← reqBool j "reuse_only_when_unique"
  .ok { initialRc := initialRc
      , ops := ops.toList
      , stickyThreshold := stickyThreshold
      , reuseOnlyWhenUnique := reuseOnlyWhenUnique }

/-! ### Top-Level Witness Validator -/

/-- Validate a serialized `HirPassWitness` JSON string. Returns `Except.ok banner` or `Except.error reason`. -/
def validateWitnessJson (raw : String) : Except String String := do
  let j ← match Json.parse raw with
    | .ok v => .ok v
    | .error e => .error s!"json parse error: {e}"
  let ver ← reqNat j "schema_version"
  if ver != 1 then
    throw s!"unsupported schema_version {ver} (expected 1)"
  let modName ← reqNonEmptyStr j "module"
  let fnName ← reqNonEmptyStr j "fn_name"
  let passKind ← reqStr j "pass_kind"
  let tag := s!"{modName}::{fnName} [{passKind}]"
  match passKind with
  | "deforestation" =>
      let payload ← reqObj j "deforestation"
      let w ← parseDeforestation payload
      if DeforestationSpec.checkDeforestationWitness w then
        .ok s!"TV_PASS: {tag}"
      else
        .error s!"{tag}: deforestation witness check failed (flags or semantic equivalence violated)"
  | "auto_soa" =>
      let payload ← reqObj j "auto_soa"
      let w ← parseAutoSoa payload
      if AutoSoaSpec.checkAutoSoaWitness w then
        .ok s!"TV_PASS: {tag}"
      else
        .error s!"{tag}: auto_soa witness check failed (alignment, field widths, rectangularity, roundtrip, or projection violated)"
  | "perceus_30bit" =>
      let payload ← reqObj j "perceus_30bit"
      let w ← parsePerceus30Bit payload
      if Perceus30BitSpec.checkPerceus30BitWitness w then
        .ok s!"TV_PASS: {tag}"
      else
        .error s!"{tag}: perceus_30bit witness check failed (sticky threshold, unique reuse flag, RC bounds, or trace safety violated)"
  | other =>
      .error s!"{modName}::{fnName}: unsupported pass_kind '{other}'"

/-! ### Built-In Positive & Adversarial Negative Self-Test Suite -/

private structure SelfTestCase where
  name       : String
  expectPass : Bool
  json       : String

private def selfTestCases : List SelfTestCase := [
  -- Deforestation: positive cases
  { name := "deforestation_valid_multi_row"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"step_bodies\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":4,\"dt_scaled\":100,\"pred_min_mass\":1,\"rows\":[{\"x\":10,\"vx\":2,\"mass\":5},{\"x\":-5,\"vx\":3,\"mass\":0},{\"x\":20,\"vx\":-4,\"mass\":1},{\"x\":0,\"vx\":7,\"mass\":-2}],\"fused_single_pass\":true,\"preserves_order\":true,\"pure_effect\":true}}" }
  ,
  { name := "deforestation_valid_schema_example"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"step_one\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":4,\"dt_scaled\":100,\"pred_min_mass\":1,\"rows\":[{\"x\":10,\"vx\":2,\"mass\":5}],\"fused_single_pass\":true,\"preserves_order\":true,\"pure_effect\":true}}" }
  ,
  { name := "deforestation_valid_empty_table"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"step_empty\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":0,\"dt_scaled\":50,\"pred_min_mass\":1,\"rows\":[],\"fused_single_pass\":true,\"preserves_order\":true,\"pure_effect\":true}}" }
  ,
  { name := "deforestation_valid_expected_sum"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"step_sum\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":2,\"dt_scaled\":10,\"pred_min_mass\":1,\"rows\":[{\"x\":10,\"vx\":2,\"mass\":5},{\"x\":100,\"vx\":9,\"mass\":0}],\"fused_single_pass\":true,\"preserves_order\":true,\"pure_effect\":true,\"expected_sum\":30}}" }
  ,
  -- Deforestation: adversarial tampered cases
  { name := "deforestation_tamper_not_single_pass"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"bad1\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":1,\"dt_scaled\":10,\"pred_min_mass\":1,\"rows\":[{\"x\":10,\"vx\":2,\"mass\":5}],\"fused_single_pass\":false,\"preserves_order\":true,\"pure_effect\":true}}" }
  ,
  { name := "deforestation_tamper_order_broken"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"bad2\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":1,\"dt_scaled\":10,\"pred_min_mass\":1,\"rows\":[{\"x\":10,\"vx\":2,\"mass\":5}],\"fused_single_pass\":true,\"preserves_order\":false,\"pure_effect\":true}}" }
  ,
  { name := "deforestation_tamper_impure_effect"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"bad3\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":1,\"dt_scaled\":10,\"pred_min_mass\":1,\"rows\":[{\"x\":10,\"vx\":2,\"mass\":5}],\"fused_single_pass\":true,\"preserves_order\":true,\"pure_effect\":false}}" }
  ,
  { name := "deforestation_tamper_wrong_expected_sum"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"physics\",\"fn_name\":\"bad4\",\"pass_kind\":\"deforestation\",\"deforestation\":{\"elem_count\":1,\"dt_scaled\":10,\"pred_min_mass\":1,\"rows\":[{\"x\":10,\"vx\":2,\"mass\":5}],\"fused_single_pass\":true,\"preserves_order\":true,\"pure_effect\":true,\"expected_sum\":999}}" }
  ,
  -- Auto-SoA: positive cases
  { name := "auto_soa_valid_body_table"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"sim\",\"fn_name\":\"layout_body\",\"pass_kind\":\"auto_soa\",\"auto_soa\":{\"struct_name\":\"Body\",\"col_align\":64,\"field_widths\":[8,8,8,8,8],\"rows\":[[10,20,1,2,5],[-3,7,0,4,9]],\"order_preserving\":true}}" }
  ,
  { name := "auto_soa_valid_mixed_pow2_widths"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"sim\",\"fn_name\":\"layout_mixed\",\"pass_kind\":\"auto_soa\",\"auto_soa\":{\"struct_name\":\"Mixed\",\"col_align\":64,\"field_widths\":[1,2,4,8,16],\"rows\":[[1,2,3,4,5]],\"order_preserving\":true}}" }
  ,
  -- Auto-SoA: adversarial tampered cases
  { name := "auto_soa_tamper_bad_alignment_32"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"sim\",\"fn_name\":\"bad_align\",\"pass_kind\":\"auto_soa\",\"auto_soa\":{\"struct_name\":\"Body\",\"col_align\":32,\"field_widths\":[8,8],\"rows\":[[1,2]],\"order_preserving\":true}}" }
  ,
  { name := "auto_soa_tamper_order_not_preserved"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"sim\",\"fn_name\":\"bad_ord\",\"pass_kind\":\"auto_soa\",\"auto_soa\":{\"struct_name\":\"Body\",\"col_align\":64,\"field_widths\":[8,8],\"rows\":[[1,2]],\"order_preserving\":false}}" }
  ,
  { name := "auto_soa_tamper_non_pow2_width"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"sim\",\"fn_name\":\"bad_width\",\"pass_kind\":\"auto_soa\",\"auto_soa\":{\"struct_name\":\"Body\",\"col_align\":64,\"field_widths\":[8,3,8],\"rows\":[[1,2,3]],\"order_preserving\":true}}" }
  ,
  { name := "auto_soa_tamper_jagged_rows"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"sim\",\"fn_name\":\"bad_rect\",\"pass_kind\":\"auto_soa\",\"auto_soa\":{\"struct_name\":\"Body\",\"col_align\":64,\"field_widths\":[8,8,8],\"rows\":[[1,2,3],[4,5]],\"order_preserving\":true}}" }
  ,
  { name := "auto_soa_tamper_empty_widths"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"sim\",\"fn_name\":\"bad_empty\",\"pass_kind\":\"auto_soa\",\"auto_soa\":{\"struct_name\":\"Body\",\"col_align\":64,\"field_widths\":[],\"rows\":[],\"order_preserving\":true}}" }
  ,
  -- Perceus 30-Bit: positive cases
  { name := "perceus_30bit_valid_full_lifecycle"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"rc_lifecycle\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":0,\"ops\":[\"dup_local\",\"drop_local\",\"drop_reuse_local\",\"promote_atomic\",\"dup_atomic\",\"drop_atomic\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":true}}" }
  ,
  { name := "perceus_30bit_valid_sticky_saturation"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"rc_sticky\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":1073741823,\"ops\":[\"dup_local\",\"drop_local\",\"drop_reuse_local\",\"dup_atomic\",\"drop_atomic\",\"drop_reuse_atomic\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":true}}" }
  ,
  { name := "perceus_30bit_valid_atomic_reuse"
  , expectPass := true
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"rc_atomic_fbip\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":-1,\"ops\":[\"dup_atomic\",\"drop_atomic\",\"drop_reuse_atomic\",\"alloc_reused\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":true}}" }
  ,
  -- Perceus 30-Bit: adversarial tampered cases
  { name := "perceus_30bit_tamper_wrong_sticky_threshold"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"bad_thresh\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":0,\"ops\":[\"dup_local\"],\"sticky_threshold\":-2147483648,\"reuse_only_when_unique\":true}}" }
  ,
  { name := "perceus_30bit_tamper_reuse_non_unique_flag"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"bad_flag\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":0,\"ops\":[\"drop_reuse_local\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":false}}" }
  ,
  { name := "perceus_30bit_tamper_double_free_uaf"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"bad_uaf\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":0,\"ops\":[\"drop_local\",\"drop_local\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":true}}" }
  ,
  { name := "perceus_30bit_tamper_local_op_after_promote"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"bad_race\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":0,\"ops\":[\"promote_atomic\",\"drop_local\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":true}}" }
  ,
  { name := "perceus_30bit_tamper_rc_above_30bit_ceiling"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"bad_init\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":1073741824,\"ops\":[\"dup_local\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":true}}" }
  ,
  { name := "perceus_30bit_tamper_unknown_op"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"rt\",\"fn_name\":\"bad_op\",\"pass_kind\":\"perceus_30bit\",\"perceus_30bit\":{\"initial_rc\":0,\"ops\":[\"bogus_op\"],\"sticky_threshold\":-1073741824,\"reuse_only_when_unique\":true}}" }
  ,
  -- Top-level envelope tampered cases
  { name := "envelope_tamper_schema_v2"
  , expectPass := false
  , json := "{\"schema_version\":2,\"module\":\"m\",\"fn_name\":\"f\",\"pass_kind\":\"deforestation\"}" }
  ,
  { name := "envelope_tamper_unknown_pass_kind"
  , expectPass := false
  , json := "{\"schema_version\":1,\"module\":\"m\",\"fn_name\":\"f\",\"pass_kind\":\"loop_unroll\"}" }
]

/-- Execute all built-in self-tests and overflow-free bounds checks. -/
def runSelfTest : IO UInt32 := do
  let mut passed := 0
  let mut failed := 0
  for tc in selfTestCases do
    let res := validateWitnessJson tc.json
    let actualPass := match res with | .ok _ => true | .error _ => false
    if actualPass == tc.expectPass then
      passed := passed + 1
    else
      failed := failed + 1
      IO.eprintln s!"SELF_TEST_MISMATCH [{tc.name}]: expected pass={tc.expectPass}, got {res}"
  -- Direct check of overflow-free subtraction/shift bounds guard against 64-bit mul wraparound.
  let wrapRejected := !AutoSoaSpec.boundsCheckShift 0 0x2000000000000001 64 3
  let validBounds := AutoSoaSpec.boundsCheckShift 8 4 40 3
  if wrapRejected && validBounds then
    passed := passed + 1
  else
    failed := failed + 1
    IO.eprintln "SELF_TEST_MISMATCH [bounds_check_shift_overflow_guard]"
  if failed == 0 then
    IO.println s!"TV_SELF_TEST_PASS: {passed}/{passed} positive & adversarial witness checks verified."
    return 0
  else
    IO.eprintln s!"TV_SELF_TEST_FAIL: {failed} checks failed out of {passed + failed}."
    return 1

end VuroHirTV.ValidatorCli

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--self-test"] =>
      VuroHirTV.ValidatorCli.runSelfTest
  | ["--check", path] =>
      let raw? ← try
        let txt ← IO.FS.readFile path
        pure (Except.ok txt)
      catch e =>
        pure (Except.error s!"cannot read witness file '{path}': {e}")
      match raw? with
      | .error msg =>
          IO.println s!"TV_FAIL: {msg}"
          return 1
      | .ok txt =>
          match VuroHirTV.ValidatorCli.validateWitnessJson txt with
          | .ok okMsg =>
              IO.println okMsg
              return 0
          | .error errMsg =>
              IO.println s!"TV_FAIL: {errMsg}"
              return 1
  | _ =>
      IO.eprintln "Usage: vuro_hir_tv [--check <witness.json> | --self-test]"
      return 2
