/-!
# VURO Finite-Width Model 2 — `PerceusI32Model` (Gap G12)

Finite signed `Int32` Perceus FBIP reference-counting state machine:
- `rc = 0`          : unique owner (fast non-atomic `dropReuse` and `writeUnique`)
- `rc > 0`          : thread-local shared (`rc + 1` refs, non-atomic dup/drop)
- `INT32_MIN < rc < 0` : thread-shared atomic (`-rc` refs, irreversible promotion)
- `rc = INT32_MIN`  : sticky/immortal sentinel (never freed, never underflows)
-/

namespace Specs.Models.PerceusI32Model

/-- Signed 32-bit sticky/immortal sentinel (`-2147483648`). -/
def INT32_MIN : Int32 := Int32.minValue

/-- Signed 32-bit positive maximum (`2147483647`). -/
def INT32_MAX : Int32 := Int32.maxValue

/-- Five-way observable RC state class for coverage obligations. -/
inductive RcClass where
  | unique       : RcClass
  | localShared  : RcClass
  | atomicShared : RcClass
  | sticky       : RcClass
  | freed        : RcClass
  deriving Repr, DecidableEq

/-- Finite signed `Int32` Perceus RC object state. -/
structure RcObject where
  alive  : Bool
  rc     : Int32
  writes : Nat
  deriving Repr, DecidableEq

/-- Classify an `RcObject` into its exact `RcClass`. -/
def rcClass (obj : RcObject) : RcClass :=
  if !obj.alive then .freed
  else if obj.rc == 0 then .unique
  else if obj.rc > 0 then .localShared
  else if obj.rc == INT32_MIN then .sticky
  else .atomicShared

/-- Initial freshly allocated unique object (`rc = 0`). -/
def RcObject.fresh : RcObject :=
  { alive := true, rc := 0, writes := 0 }

/-- Perceus FBIP operations. -/
inductive PerceusOp where
  | dup           : PerceusOp
  | drop          : PerceusOp
  | dropReuse     : PerceusOp
  | promoteAtomic : PerceusOp
  | writeUnique   : PerceusOp
  deriving Repr, DecidableEq

/-- Deterministic transition outcomes. -/
inductive PerceusOutcome where
  | okLocalDup        : PerceusOutcome
  | okAtomicDup       : PerceusOutcome
  | okSaturatedSticky : PerceusOutcome
  | okStickyNoop      : PerceusOutcome
  | okLocalDec        : PerceusOutcome
  | okAtomicDec       : PerceusOutcome
  | okFreed           : PerceusOutcome
  | okReuseToken      : PerceusOutcome
  | okDropNoReuse     : PerceusOutcome
  | okPromoted        : PerceusOutcome
  | okAlreadyAtomic   : PerceusOutcome
  | okWriteUnique     : PerceusOutcome
  | errNotUnique      : PerceusOutcome
  | errFreed          : PerceusOutcome
  deriving Repr, DecidableEq

/-- Result pair `(nextState, outcome)` for a single Perceus step. -/
structure StepResult where
  obj     : RcObject
  outcome : PerceusOutcome
  deriving Repr, DecidableEq

/-- Execute one Perceus RC operation with exact finite signed `Int32` semantics. -/
def step (obj : RcObject) (op : PerceusOp) : StepResult :=
  if !obj.alive then
    { obj := obj, outcome := .errFreed }
  else
    match op with
    | .dup =>
        if obj.rc == INT32_MIN then
          { obj := obj, outcome := .okStickyNoop }
        else if obj.rc >= 0 then
          if obj.rc == INT32_MAX then
            { obj := { obj with rc := INT32_MIN }, outcome := .okSaturatedSticky }
          else
            { obj := { obj with rc := obj.rc + 1 }, outcome := .okLocalDup }
        else
          -- Atomic shared (`INT32_MIN < rc < 0`): decrement toward `INT32_MIN`.
          let next := obj.rc - 1
          if next == INT32_MIN then
            { obj := { obj with rc := INT32_MIN }, outcome := .okSaturatedSticky }
          else
            { obj := { obj with rc := next }, outcome := .okAtomicDup }
    | .drop =>
        if obj.rc == 0 then
          { obj := { obj with alive := false }, outcome := .okFreed }
        else if obj.rc > 0 then
          { obj := { obj with rc := obj.rc - 1 }, outcome := .okLocalDec }
        else if obj.rc == INT32_MIN then
          { obj := obj, outcome := .okStickyNoop }
        else if obj.rc == -1 then
          { obj := { obj with alive := false, rc := 0 }, outcome := .okFreed }
        else
          { obj := { obj with rc := obj.rc + 1 }, outcome := .okAtomicDec }
    | .dropReuse =>
        if obj.rc == 0 then
          -- Unique owner: emit FBIP reuse token in place with zero alloc/free and zero atomic RMW.
          { obj := obj, outcome := .okReuseToken }
        else if obj.rc > 0 then
          { obj := { obj with rc := obj.rc - 1 }, outcome := .okDropNoReuse }
        else if obj.rc == INT32_MIN then
          { obj := obj, outcome := .okStickyNoop }
        else if obj.rc == -1 then
          -- Final atomic ref: frees safely without emitting a non-atomic unique reuse token.
          { obj := { obj with alive := false, rc := 0 }, outcome := .okFreed }
        else
          { obj := { obj with rc := obj.rc + 1 }, outcome := .okDropNoReuse }
    | .promoteAtomic =>
        if obj.rc == INT32_MIN then
          { obj := obj, outcome := .okStickyNoop }
        else if obj.rc < 0 then
          { obj := obj, outcome := .okAlreadyAtomic }
        else if obj.rc == INT32_MAX then
          { obj := { obj with rc := INT32_MIN }, outcome := .okSaturatedSticky }
        else
          -- `0 <= rc < INT32_MAX`: logical count `rc + 1` maps to `-(rc + 1) < 0`.
          { obj := { obj with rc := -(obj.rc + 1) }, outcome := .okPromoted }
    | .writeUnique =>
        if obj.rc == 0 then
          { obj := { obj with writes := obj.writes + 1 }, outcome := .okWriteUnique }
        else
          { obj := obj, outcome := .errNotUnique }

/-- Execute a finite trace of Perceus operations left-to-right. -/
def runOps (obj : RcObject) : List PerceusOp → RcObject
  | [] => obj
  | op :: rest => runOps (step obj op).obj rest

/-! ### Formal Safety Contract (`PerceusI32Spec`) -/

/-- `dropReuse` emits a reuse token iff the object is strictly `.unique` (`rc = 0`, alive). -/
def DropReuseOnlyUniqueSpec : Prop :=
  ∀ obj : RcObject,
    (step obj .dropReuse).outcome = .okReuseToken ↔ rcClass obj = .unique

/-- `writeUnique` succeeds iff the object is strictly `.unique` (`rc = 0`, alive). -/
def WriteUniqueOnlyUniqueSpec : Prop :=
  ∀ obj : RcObject,
    (step obj .writeUnique).outcome = .okWriteUnique ↔ rcClass obj = .unique

/-- Sticky (`rc = INT32_MIN`) objects are permanently immortal across arbitrary traces. -/
def StickyImmortalSpec : Prop :=
  ∀ (obj : RcObject) (ops : List PerceusOp),
    rcClass obj = .sticky →
    let obj' := runOps obj ops
    obj' = obj ∧ obj'.alive = true ∧ obj'.rc = INT32_MIN

/-- Atomic promotion is irreversible: a live negative RC never reverts to `rc >= 0` while alive. -/
def AtomicIrreversibleSpec : Prop :=
  ∀ (obj : RcObject) (ops : List PerceusOp),
    obj.alive = true → obj.rc < 0 →
    let obj' := runOps obj ops
    obj'.alive = false ∨ obj'.rc < 0

/-- Local `dup` at `INT32_MAX` saturates cleanly to `INT32_MIN` (sticky) without signed wraparound. -/
def LocalDupSaturatesSpec : Prop :=
  ∀ obj : RcObject,
    obj.alive = true → obj.rc = INT32_MAX →
    (step obj .dup).obj.rc = INT32_MIN ∧
    rcClass (step obj .dup).obj = .sticky ∧
    (step obj .dup).outcome = .okSaturatedSticky

/-- `promoteAtomic` on any live non-negative RC always yields a live negative RC. -/
def PromoteYieldsNegativeSpec : Prop :=
  ∀ obj : RcObject,
    obj.alive = true → obj.rc ≥ 0 →
    (step obj .promoteAtomic).obj.alive = true ∧
    (step obj .promoteAtomic).obj.rc < 0

/-- Freed objects are absorbing and reject all further operations. -/
def FreedAbsorbingSpec : Prop :=
  ∀ (obj : RcObject) (op : PerceusOp),
    obj.alive = false →
    (step obj op).obj = obj ∧ (step obj op).outcome = .errFreed

/-- Master contract for `PerceusI32Model`. -/
def PerceusI32Spec : Prop :=
  DropReuseOnlyUniqueSpec ∧
  WriteUniqueOnlyUniqueSpec ∧
  StickyImmortalSpec ∧
  AtomicIrreversibleSpec ∧
  LocalDupSaturatesSpec ∧
  PromoteYieldsNegativeSpec ∧
  FreedAbsorbingSpec

end Specs.Models.PerceusI32Model
