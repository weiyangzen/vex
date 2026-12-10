/-!
# VURO HIR Translation Validation Spec 3 — Perceus 30-Bit Sticky FBIP (`Perceus30BitSpec`)

Formalizes the unified **30-bit sticky guard band** Perceus Functional-But-In-Place
(FBIP) reference-counting state machine (`VuroHIR` v1.1–v1.2):
- `RC_STICKY    = -0x40000000 = -1073741824` (`-2^30`, upper bound of sticky guard band)
- `RC_MAX_LOCAL =  0x3FFFFFFF =  1073741823` (`2^30 - 1`, local shared ceiling)
- `INT32_MIN    = -0x80000000 = -2147483648` (`-2^31`, signed 32-bit minimum)

State partitioning for live objects (`rc ≤ RC_MAX_LOCAL`):
- `rc == 0`                  : unique owner (0 atomic RMWs; eligible for `dropReuseLocal`)
- `0 < rc ≤ RC_MAX_LOCAL`    : thread-local shared (`rc + 1` logical refs, non-atomic ops)
- `RC_STICKY < rc < 0`       : thread-shared atomic (`-rc` logical refs; `-1` is final ref)
- `INT32_MIN ≤ rc ≤ RC_STICKY`: **sticky guard band** (immortal, `2^30` headroom above
  `INT32_MIN` so racing concurrent atomic decrements never wrap into positive integers!)
-/

namespace Specs.HirTV.Perceus30BitSpec

/-- Signed 32-bit minimum (`-2147483648 = -2^31`). -/
def INT32_MIN : Int32 := Int32.minValue

/-- 30-bit sticky guard band upper threshold (`-0x40000000 = -1073741824 = -2^30`). -/
def RC_STICKY : Int32 := -1073741824

/-- 30-bit maximum local shared count (`0x3FFFFFFF = 1073741823 = 2^30 - 1`). -/
def RC_MAX_LOCAL : Int32 := 1073741823

/-- Exact headroom steps between `RC_STICKY` and `INT32_MIN` (`2^30 = 1073741824`). -/
def STICKY_HEADROOM : Nat := 1073741824

/-- Observable 30-bit Perceus RC state classes. -/
inductive RcClass where
  | unique       : RcClass
  | localShared  : RcClass
  | atomicShared : RcClass
  | sticky       : RcClass
  | freed        : RcClass
  | outOfBand    : RcClass
  deriving Repr, DecidableEq

/-- 30-bit Perceus FBIP heap object state. -/
structure RcObject where
  alive      : Bool
  rc         : Int32
  sizeBytes  : Nat
  payload    : Int
  reuseToken : Option Nat
  deriving Repr, DecidableEq

/-- Classify an `RcObject` into its exact 30-bit RC state class. -/
def rcClass (obj : RcObject) : RcClass :=
  if !obj.alive then .freed
  else if obj.rc == 0 then .unique
  else if 0 < obj.rc && obj.rc ≤ RC_MAX_LOCAL then .localShared
  else if obj.rc ≤ RC_STICKY then .sticky
  else if obj.rc < 0 then .atomicShared
  else .outOfBand

/-- Construct an initial live object with signed 32-bit reference count `initRc`. -/
def initialObj (initRc : Int) (sizeBytes : Nat := 64) (payload : Int := 0) : RcObject :=
  { alive := true
  , rc := Int32.ofInt initRc
  , sizeBytes := sizeBytes
  , payload := payload
  , reuseToken := none }

/-- Perceus 30-bit FBIP machine operations. -/
inductive PerceusOp where
  | dupLocal        : PerceusOp
  | dropLocal       : PerceusOp
  | dropReuseLocal  : PerceusOp
  | promoteAtomic   : PerceusOp
  | dupAtomic       : PerceusOp
  | dropAtomic      : PerceusOp
  | dropReuseAtomic : PerceusOp
  | allocReused (reqSize : Nat) (newPayload : Int) : PerceusOp
  deriving Repr, DecidableEq

/-- True for pure reference-count operations (all ops except `allocReused`). -/
def isRcOp : PerceusOp → Bool
  | .allocReused _ _ => false
  | _ => true

/-- Deterministic step outcomes for the 30-bit Perceus FBIP machine. -/
inductive PerceusOutcome where
  | okLocalDup              : PerceusOutcome
  | okLocalDec              : PerceusOutcome
  | okAtomicDup             : PerceusOutcome
  | okAtomicDec             : PerceusOutcome
  | okPromoted              : PerceusOutcome
  | okAlreadyAtomic         : PerceusOutcome
  | okSaturatedSticky       : PerceusOutcome
  | okStickyNoop            : PerceusOutcome
  | okFreed                 : PerceusOutcome
  | okDropNoReuse           : PerceusOutcome
  | okReuseToken (sz : Nat) : PerceusOutcome
  | okReusedInPlace         : PerceusOutcome
  | okFreshAllocFallback    : PerceusOutcome
  | errFreed                : PerceusOutcome
  | errNotLocal             : PerceusOutcome
  | errNotAtomic            : PerceusOutcome
  deriving Repr, DecidableEq

/-- True iff an outcome emitted an FBIP reuse token. -/
def isReuseOutcome : PerceusOutcome → Bool
  | .okReuseToken _ => true
  | _ => false

/-- True iff an outcome is a protocol/memory safety error. -/
def isErrorOutcome : PerceusOutcome → Bool
  | .errFreed | .errNotLocal | .errNotAtomic => true
  | _ => false

/-- Step result pair `(nextObj, outcome)`. -/
structure StepResult where
  obj     : RcObject
  outcome : PerceusOutcome
  deriving Repr, DecidableEq

/-- Execute one 30-bit sticky guard band Perceus FBIP operation. -/
def step (obj : RcObject) (op : PerceusOp) : StepResult :=
  match op with
  | .allocReused reqSize newPayload =>
      match obj.reuseToken with
      | some sz =>
          if sz == reqSize then
            { obj := { alive := true, rc := 0, sizeBytes := reqSize,
                       payload := newPayload, reuseToken := none }
            , outcome := .okReusedInPlace }
          else
            { obj := obj, outcome := .okFreshAllocFallback }
      | none =>
          { obj := obj, outcome := .okFreshAllocFallback }
  | _ =>
      if !obj.alive then
        { obj := obj, outcome := .errFreed }
      else if obj.rc ≤ RC_STICKY then
        -- Entire sticky guard band `[INT32_MIN, RC_STICKY]` is permanently immortal.
        { obj := obj, outcome := .okStickyNoop }
      else
        match op with
        | .dupLocal =>
            if obj.rc < 0 then
              { obj := obj, outcome := .errNotLocal }
            else if obj.rc ≥ RC_MAX_LOCAL then
              { obj := { obj with rc := RC_STICKY, reuseToken := none }
              , outcome := .okSaturatedSticky }
            else
              { obj := { obj with rc := obj.rc + 1, reuseToken := none }
              , outcome := .okLocalDup }
        | .dropLocal =>
            if obj.rc < 0 then
              { obj := obj, outcome := .errNotLocal }
            else if obj.rc == 0 then
              { obj := { obj with alive := false, rc := 0, reuseToken := none }
              , outcome := .okFreed }
            else if obj.rc ≤ RC_MAX_LOCAL then
              { obj := { obj with rc := obj.rc - 1, reuseToken := none }
              , outcome := .okLocalDec }
            else
              { obj := { obj with rc := RC_STICKY, reuseToken := none }
              , outcome := .okSaturatedSticky }
        | .dropReuseLocal =>
            if obj.rc < 0 then
              { obj := obj, outcome := .errNotLocal }
            else if obj.rc == 0 then
              -- Unique local owner: zero RMWs, emit reuse token in place.
              { obj := { obj with alive := true, rc := 0, reuseToken := some obj.sizeBytes }
              , outcome := .okReuseToken obj.sizeBytes }
            else if obj.rc ≤ RC_MAX_LOCAL then
              { obj := { obj with rc := obj.rc - 1, reuseToken := none }
              , outcome := .okDropNoReuse }
            else
              { obj := { obj with rc := RC_STICKY, reuseToken := none }
              , outcome := .okSaturatedSticky }
        | .promoteAtomic =>
            if obj.rc < 0 then
              { obj := obj, outcome := .okAlreadyAtomic }
            else if obj.rc ≥ RC_MAX_LOCAL then
              { obj := { obj with rc := RC_STICKY, reuseToken := none }
              , outcome := .okSaturatedSticky }
            else
              -- Exact 30-bit encoding: `0 ≤ rc < RC_MAX_LOCAL` maps to `-(rc + 1) ∈ (RC_STICKY, 0)`.
              { obj := { obj with rc := -(obj.rc + 1), reuseToken := none }
              , outcome := .okPromoted }
        | .dupAtomic =>
            if obj.rc ≥ 0 then
              { obj := obj, outcome := .errNotAtomic }
            else
              let next := obj.rc - 1
              if next ≤ RC_STICKY then
                { obj := { obj with rc := RC_STICKY, reuseToken := none }
                , outcome := .okSaturatedSticky }
              else
                { obj := { obj with rc := next, reuseToken := none }
                , outcome := .okAtomicDup }
        | .dropAtomic =>
            if obj.rc ≥ 0 then
              { obj := obj, outcome := .errNotAtomic }
            else if obj.rc == -1 then
              { obj := { obj with alive := false, rc := 0, reuseToken := none }
              , outcome := .okFreed }
            else
              { obj := { obj with rc := obj.rc + 1, reuseToken := none }
              , outcome := .okAtomicDec }
        | .dropReuseAtomic =>
            if obj.rc ≥ 0 then
              { obj := obj, outcome := .errNotAtomic }
            else if obj.rc == -1 then
              -- Final atomic ref (+ acquire fence): reclaim slot as exclusive FBIP reuse token.
              { obj := { obj with alive := true, rc := 0, reuseToken := some obj.sizeBytes }
              , outcome := .okReuseToken obj.sizeBytes }
            else
              { obj := { obj with rc := obj.rc + 1, reuseToken := none }
              , outcome := .okDropNoReuse }
        | .allocReused _ _ =>
            { obj := obj, outcome := .okFreshAllocFallback }

/-- Execute a finite list of Perceus operations left-to-right. -/
def runOps (obj : RcObject) : List PerceusOp → RcObject
  | [] => obj
  | op :: rest => runOps (step obj op).obj rest

/-! ### FBIP Drop-Reuse + Allocate Heap Semantics -/

/-- Outcome of an FBIP combined `dropReuse` + `allocReused` lowering step. -/
structure FbipResult where
  newObj      : RcObject
  oldSurvives : Option RcObject
  reused      : Bool
  allocDelta  : Nat
  deriving Repr, DecidableEq

/-- Local FBIP lowering: drop-reuse `obj`, then reuse in-place iff size-matched unique. -/
def fbipDropAndAllocLocal (obj : RcObject) (reqSize : Nat) (newPayload : Int) : FbipResult :=
  let r := step obj .dropReuseLocal
  match r.outcome with
  | .okReuseToken sz =>
      if sz == reqSize then
        let r2 := step r.obj (.allocReused reqSize newPayload)
        { newObj := r2.obj, oldSurvives := none, reused := true, allocDelta := 0 }
      else
        let fresh : RcObject :=
          { alive := true, rc := 0, sizeBytes := reqSize,
            payload := newPayload, reuseToken := none }
        { newObj := fresh, oldSurvives := none, reused := false, allocDelta := 1 }
  | _ =>
      let fresh : RcObject :=
        { alive := true, rc := 0, sizeBytes := reqSize,
          payload := newPayload, reuseToken := none }
      let old? := if r.obj.alive then some r.obj else none
      { newObj := fresh, oldSurvives := old?, reused := false, allocDelta := 1 }

/-- Atomic FBIP lowering: atomic drop-reuse `obj`, then reuse in-place iff size-matched last ref. -/
def fbipDropAndAllocAtomic (obj : RcObject) (reqSize : Nat) (newPayload : Int) : FbipResult :=
  let r := step obj .dropReuseAtomic
  match r.outcome with
  | .okReuseToken sz =>
      if sz == reqSize then
        let r2 := step r.obj (.allocReused reqSize newPayload)
        { newObj := r2.obj, oldSurvives := none, reused := true, allocDelta := 0 }
      else
        let fresh : RcObject :=
          { alive := true, rc := 0, sizeBytes := reqSize,
            payload := newPayload, reuseToken := none }
        { newObj := fresh, oldSurvives := none, reused := false, allocDelta := 1 }
  | _ =>
      let fresh : RcObject :=
        { alive := true, rc := 0, sizeBytes := reqSize,
          payload := newPayload, reuseToken := none }
      let old? := if r.obj.alive then some r.obj else none
      { newObj := fresh, oldSurvives := old?, reused := false, allocDelta := 1 }

/-! ### Decidable Translation Validation Witness Checker -/

/-- Step-level runtime invariant audit for a witness op trace. -/
def stepSafetyOk (obj : RcObject) (op : PerceusOp) : Bool :=
  let r := step obj op
  let noErr := !isErrorOutcome r.outcome
  let ceilOk := decide (r.obj.rc ≤ RC_MAX_LOCAL)
  let reuseOk :=
    if isReuseOutcome r.outcome then
      (op == .dropReuseLocal && obj.alive && obj.rc == 0) ||
      (op == .dropReuseAtomic && obj.alive && obj.rc == -1)
    else true
  let stickyOk :=
    if obj.alive && decide (obj.rc ≤ RC_STICKY) && isRcOp op then
      r.obj.alive && decide (r.obj.rc ≤ RC_STICKY)
    else true
  noErr && ceilOk && reuseOk && stickyOk

/-- Execute `ops` checking `stepSafetyOk` at every transition. -/
def traceAllSafe (obj : RcObject) : List PerceusOp → Bool
  | [] => true
  | op :: rest =>
      if stepSafetyOk obj op then
        traceAllSafe (step obj op).obj rest
      else
        false

/-- Witness payload emitted by `VuroHIR` Perceus 30-bit pass (`schema_version = 1`). -/
structure Perceus30BitWitness where
  initialRc           : Int
  ops                 : List PerceusOp
  stickyThreshold     : Int
  reuseOnlyWhenUnique : Bool
  deriving Repr, DecidableEq

/-- Decidable translation-validation witness check for `VuroHIR` Perceus 30-bit FBIP. -/
def checkPerceus30BitWitness (w : Perceus30BitWitness) : Bool :=
  let threshOk := w.stickyThreshold == RC_STICKY.toInt
  let initOk := decide (INT32_MIN.toInt ≤ w.initialRc) && decide (w.initialRc ≤ RC_MAX_LOCAL.toInt)
  let traceOk := traceAllSafe (initialObj w.initialRc) w.ops
  threshOk && w.reuseOnlyWhenUnique && initOk && traceOk

/-! ### Formal Safety Specifications (`Perceus30BitSpec`) -/

/-- `dropReuseLocal` emits a reuse token iff the object is live and unique (`rc == 0`). -/
def DropReuseLocalOnlyUniqueSpec : Prop :=
  ∀ obj : RcObject,
    isReuseOutcome (step obj .dropReuseLocal).outcome = true ↔
      obj.alive = true ∧ obj.rc = 0

/-- `dropReuseAtomic` emits a reuse token iff the object is live and at its final atomic ref (`rc == -1`). -/
def DropReuseAtomicOnlyLastSpec : Prop :=
  ∀ obj : RcObject,
    isReuseOutcome (step obj .dropReuseAtomic).outcome = true ↔
      obj.alive = true ∧ obj.rc = -1

/-- Once inside the sticky guard band (`rc ≤ RC_STICKY`), no sequence of RC ops ever frees or exits the band. -/
def StickyGuardBandAbsorbingSpec : Prop :=
  ∀ (obj : RcObject) (ops : List PerceusOp),
    obj.alive = true → obj.rc ≤ RC_STICKY →
    (∀ op ∈ ops, isRcOp op = true) →
    (runOps obj ops).alive = true ∧ (runOps obj ops).rc ≤ RC_STICKY

/-- Guard band headroom: `2^30` concurrent decrements below `RC_STICKY` never underflow `INT32_MIN`. -/
def StickyGuardBandHeadroomSpec : Prop :=
  ∀ k : Nat, k ≤ STICKY_HEADROOM → INT32_MIN.toInt ≤ RC_STICKY.toInt - (k : Int)

/-- Local `dupLocal` at `RC_MAX_LOCAL` saturates cleanly into `RC_STICKY` without signed wraparound. -/
def LocalDupSaturatesSpec : Prop :=
  ∀ obj : RcObject,
    obj.alive = true → obj.rc = RC_MAX_LOCAL →
    (step obj .dupLocal).obj.rc = RC_STICKY ∧
    (step obj .dupLocal).outcome = .okSaturatedSticky

/-- Atomic `dupAtomic` at `RC_STICKY + 1` saturates cleanly into `RC_STICKY` without underflow. -/
def AtomicDupSaturatesSpec : Prop :=
  ∀ obj : RcObject,
    obj.alive = true → obj.rc = RC_STICKY + 1 →
    (step obj .dupAtomic).obj.rc = RC_STICKY ∧
    (step obj .dupAtomic).outcome = .okSaturatedSticky

/-- `promoteAtomic` maps every live local count `0 ≤ rc < RC_MAX_LOCAL` into `(RC_STICKY, 0)`. -/
def PromoteAtomicExactSpec : Prop :=
  ∀ obj : RcObject,
    obj.alive = true → 0 ≤ obj.rc → obj.rc < RC_MAX_LOCAL →
    (step obj .promoteAtomic).obj.alive = true ∧
    RC_STICKY < (step obj .promoteAtomic).obj.rc ∧
    (step obj .promoteAtomic).obj.rc < 0

/-- Atomic promotion is irreversible across RC ops (excluding final-ref exclusive reclamation). -/
def AtomicPromotionIrreversibleSpec : Prop :=
  ∀ (obj : RcObject) (ops : List PerceusOp),
    obj.alive = true → obj.rc < 0 →
    (∀ op ∈ ops, isRcOp op = true ∧ op ≠ .dropReuseAtomic) →
    (runOps obj ops).alive = false ∨ (runOps obj ops).rc < 0

/-- Every operation preserves the 30-bit positive ceiling `rc ≤ RC_MAX_LOCAL`. -/
def RcCeilingInvariantSpec : Prop :=
  ∀ (obj : RcObject) (ops : List PerceusOp),
    obj.rc ≤ RC_MAX_LOCAL → (runOps obj ops).rc ≤ RC_MAX_LOCAL

/-- Size-matched FBIP reuse preserves heap value with zero allocations/leaks/UAF,
    and shared/sticky objects are never overwritten. -/
def FbipReusePreservesSemanticsSpec : Prop :=
  (∀ (obj : RcObject) (reqSize : Nat) (v : Int),
    obj.alive = true → obj.rc = 0 → obj.sizeBytes = reqSize →
    let res := fbipDropAndAllocLocal obj reqSize v
    res.reused = true ∧ res.allocDelta = 0 ∧ res.oldSurvives = none ∧
    res.newObj = { alive := true, rc := 0, sizeBytes := reqSize,
                   payload := v, reuseToken := none }) ∧
  (∀ (obj : RcObject) (reqSize : Nat) (v : Int),
    obj.alive = true → obj.rc = -1 → obj.sizeBytes = reqSize →
    let res := fbipDropAndAllocAtomic obj reqSize v
    res.reused = true ∧ res.allocDelta = 0 ∧ res.oldSurvives = none ∧
    res.newObj = { alive := true, rc := 0, sizeBytes := reqSize,
                   payload := v, reuseToken := none }) ∧
  (∀ (obj : RcObject) (reqSize : Nat) (v : Int),
    obj.alive = true → 0 < obj.rc → obj.rc ≤ RC_MAX_LOCAL →
    let res := fbipDropAndAllocLocal obj reqSize v
    res.reused = false ∧ res.allocDelta = 1 ∧ res.newObj.payload = v ∧
    ∃ old', res.oldSurvives = some old' ∧ old'.alive = true ∧ old'.payload = obj.payload) ∧
  (∀ (obj : RcObject) (reqSize : Nat) (v : Int),
    obj.alive = true → RC_STICKY < obj.rc → obj.rc < -1 →
    let res := fbipDropAndAllocAtomic obj reqSize v
    res.reused = false ∧ res.allocDelta = 1 ∧ res.newObj.payload = v ∧
    ∃ old', res.oldSurvives = some old' ∧ old'.alive = true ∧ old'.payload = obj.payload)

/-- Soundness of the executable Perceus 30-bit witness checker. -/
def Perceus30BitCheckerSoundSpec : Prop :=
  ∀ w : Perceus30BitWitness,
    checkPerceus30BitWitness w = true →
    w.stickyThreshold = RC_STICKY.toInt ∧
    w.reuseOnlyWhenUnique = true ∧
    traceAllSafe (initialObj w.initialRc) w.ops = true

/-- Sticky guard band objects never emit reuse tokens and are never overwritten by FBIP reuse. -/
def StickyGuardBandNeverReusedSpec : Prop :=
  ∀ (obj : RcObject) (reqSize : Nat) (v : Int),
    obj.alive = true → obj.rc ≤ RC_STICKY →
    isReuseOutcome (step obj .dropReuseLocal).outcome = false ∧
    isReuseOutcome (step obj .dropReuseAtomic).outcome = false ∧
    (fbipDropAndAllocLocal obj reqSize v).reused = false ∧
    (fbipDropAndAllocLocal obj reqSize v).oldSurvives = some obj ∧
    (fbipDropAndAllocAtomic obj reqSize v).reused = false ∧
    (fbipDropAndAllocAtomic obj reqSize v).oldSurvives = some obj

/-- Freed objects are absorbing under all RC operations and always return `errFreed`. -/
def FreedAbsorbingRcSpec : Prop :=
  ∀ (obj : RcObject) (op : PerceusOp),
    obj.alive = false → isRcOp op = true →
    (step obj op).obj = obj ∧ (step obj op).outcome = .errFreed

/-- Master formal contract for the `VuroHIR` Perceus 30-bit FBIP pass. -/
def Perceus30BitSpec : Prop :=
  DropReuseLocalOnlyUniqueSpec ∧
  DropReuseAtomicOnlyLastSpec ∧
  StickyGuardBandAbsorbingSpec ∧
  StickyGuardBandHeadroomSpec ∧
  StickyGuardBandNeverReusedSpec ∧
  LocalDupSaturatesSpec ∧
  AtomicDupSaturatesSpec ∧
  PromoteAtomicExactSpec ∧
  AtomicPromotionIrreversibleSpec ∧
  RcCeilingInvariantSpec ∧
  FreedAbsorbingRcSpec ∧
  FbipReusePreservesSemanticsSpec ∧
  Perceus30BitCheckerSoundSpec

end Specs.HirTV.Perceus30BitSpec
