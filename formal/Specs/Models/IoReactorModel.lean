/-!
# VURO Finite-Width Model 3 — `IoReactorModel` (Gap G10 + Static Allocation & Crash Recovery)

TigerBeetle-style `IoReactor` (`init` -> `static` -> `deinit`) with:
- `FixedBufferSlab` (`free`, `leased`, `poisoned` — poisoned slabs are monotonically quarantined),
- Bounded `OpPool` capacity backpressure (`errOpPoolFull`),
- Non-reentrant submission queue (`errReentrant`),
- Deterministic crash/restart recovery (`crashRestart`),
- Fair per-exact-address FIFO `FutexQueue` (`futexWait`, `futexWakeExact n`) immune
  to hash-bucket collision lost wakeups.
-/

namespace Specs.Models.IoReactorModel

/-- Reactor lifecycle phase: heap allocation is permitted only in `.init`. -/
inductive ReactorPhase where
  | init   : ReactorPhase
  | static : ReactorPhase
  | deinit : ReactorPhase
  deriving Repr, DecidableEq

/-- Fixed buffer slab ownership state. -/
inductive SlabState where
  | free     : SlabState
  | leased   : SlabState
  | poisoned : SlabState
  deriving Repr, DecidableEq

/-- An in-flight I/O operation holding an exclusive lease on `slabIdx`. -/
structure InFlightOp where
  opId    : UInt32
  slabIdx : Nat
  deriving Repr, DecidableEq

/-- A thread parked in the fair per-address futex queue. -/
structure FutexWaiter where
  addr       : UInt64
  tid        : UInt32
  deadlineNs : UInt64
  deriving Repr, DecidableEq

/-- Complete state of `IoReactor` + `FutexQueue`. -/
structure ReactorState where
  phase        : ReactorPhase
  slabs        : List SlabState
  opCap        : Nat
  inFlight     : List InFlightOp
  submitting   : Bool
  futexWaiters : List FutexWaiter
  lastWoken    : List UInt32
  deriving Repr, DecidableEq

/-- Deterministic transition outcomes. -/
inductive ReactorOutcome where
  | okGrewSlabs             : ReactorOutcome
  | okEnteredStatic         : ReactorOutcome
  | okSubmittingUpdated     : ReactorOutcome
  | okSubmitted             : ReactorOutcome
  | okCompleted             : ReactorOutcome
  | okCompletedPoisoned     : ReactorOutcome
  | okPoisoned              : ReactorOutcome
  | okCrashRecovered        : ReactorOutcome
  | okDeinit                : ReactorOutcome
  | okFutexWaiting          : ReactorOutcome
  | okFutexWoken (n : Nat)  : ReactorOutcome
  | errHeapForbiddenStatic  : ReactorOutcome
  | errBadPhase             : ReactorOutcome
  | errReentrant            : ReactorOutcome
  | errOpPoolFull           : ReactorOutcome
  | errInvalidSlab          : ReactorOutcome
  | errSlabBusy             : ReactorOutcome
  | errSlabPoisoned         : ReactorOutcome
  | errOpNotFound           : ReactorOutcome
  | errFutexValueChanged    : ReactorOutcome
  deriving Repr, DecidableEq

/-- Operations on `IoReactor` and `FutexQueue`. -/
inductive ReactorOp where
  | growSlabPool (count : Nat)                                                   : ReactorOp
  | enterStatic                                                                  : ReactorOp
  | setSubmitting (flag : Bool)                                                  : ReactorOp
  | submitOp (opId : UInt32) (slabIdx : Nat)                                     : ReactorOp
  | completeOp (opId : UInt32) (poison : Bool)                                   : ReactorOp
  | poisonSlab (slabIdx : Nat)                                                   : ReactorOp
  | crashRestart (quiesced : Bool)                                               : ReactorOp
  | deinit                                                                       : ReactorOp
  | futexWait (addr : UInt64) (tid : UInt32) (curVal expVal : UInt32) (dl : UInt64) : ReactorOp
  | futexWakeExact (addr : UInt64) (n : Nat)                                     : ReactorOp
  deriving Repr, DecidableEq

/-- Result pair `(nextState, outcome)` for a single step. -/
structure StepResult where
  state   : ReactorState
  outcome : ReactorOutcome
  deriving Repr, DecidableEq

/-- Create an initial `.init` reactor with `numSlabs` free slabs and `opCap` capacity. -/
def ReactorState.mkInit (numSlabs opCap : Nat) : ReactorState :=
  { phase := .init
  , slabs := List.replicate numSlabs .free
  , opCap := opCap
  , inFlight := []
  , submitting := false
  , futexWaiters := []
  , lastWoken := [] }

/-- Remove the first in-flight op with matching `opId`, returning `(found?, remaining)`. -/
def removeInFlight (opId : UInt32) : List InFlightOp → Option InFlightOp × List InFlightOp
  | [] => (none, [])
  | op :: rest =>
      if op.opId == opId then (some op, rest)
      else
        let (found, rem) := removeInFlight opId rest
        (found, op :: rem)

/-- Count waiters parked on exact address `addr`. -/
def countAddr (ws : List FutexWaiter) (addr : UInt64) : Nat :=
  match ws with
  | [] => 0
  | w :: rest => (if w.addr == addr then 1 else 0) + countAddr rest addr

/-- Wake up to `n` FIFO waiters matching exact address `addr`, leaving other addresses untouched. -/
def wakeExactAux (addr : UInt64) : Nat → List FutexWaiter → List UInt32 × List FutexWaiter
  | _, [] => ([], [])
  | 0, ws => ([], ws)
  | n + 1, w :: rest =>
      if w.addr == addr then
        let (woken, rem) := wakeExactAux addr n rest
        (w.tid :: woken, rem)
      else
        let (woken, rem) := wakeExactAux addr (n + 1) rest
        (woken, w :: rem)

/-- Recover slab states after crash: `.poisoned` stays `.poisoned`; `.leased` frees only if quiesced. -/
def recoverSlab (quiesced : Bool) : SlabState → SlabState
  | .free     => .free
  | .poisoned => .poisoned
  | .leased   => if quiesced then .free else .poisoned

/-- Execute a single transition step on `IoReactor`. -/
def step (s : ReactorState) : ReactorOp → StepResult
  | .growSlabPool count =>
      match s.phase with
      | .init =>
          { state := { s with slabs := s.slabs ++ List.replicate count .free }
          , outcome := .okGrewSlabs }
      | .static =>
          { state := s, outcome := .errHeapForbiddenStatic }
      | .deinit =>
          { state := s, outcome := .errBadPhase }
  | .enterStatic =>
      match s.phase with
      | .init =>
          { state := { s with phase := .static, submitting := false }
          , outcome := .okEnteredStatic }
      | _ =>
          { state := s, outcome := .errBadPhase }
  | .setSubmitting flag =>
      match s.phase with
      | .static =>
          { state := { s with submitting := flag }
          , outcome := .okSubmittingUpdated }
      | _ =>
          { state := s, outcome := .errBadPhase }
  | .submitOp opId slabIdx =>
      match s.phase with
      | .static =>
          if s.submitting then
            { state := s, outcome := .errReentrant }
          else if s.inFlight.length >= s.opCap then
            { state := s, outcome := .errOpPoolFull }
          else
            match s.slabs[slabIdx]? with
            | none => { state := s, outcome := .errInvalidSlab }
            | some .leased => { state := s, outcome := .errSlabBusy }
            | some .poisoned => { state := s, outcome := .errSlabPoisoned }
            | some .free =>
                let op : InFlightOp := { opId := opId, slabIdx := slabIdx }
                { state := { s with
                    slabs := s.slabs.set slabIdx .leased
                    inFlight := s.inFlight ++ [op] }
                , outcome := .okSubmitted }
      | _ =>
          { state := s, outcome := .errBadPhase }
  | .completeOp opId poison =>
      match s.phase with
      | .static =>
          match removeInFlight opId s.inFlight with
          | (none, _) => { state := s, outcome := .errOpNotFound }
          | (some op, rem) =>
              let nextSlab :=
                match s.slabs[op.slabIdx]? with
                | some .poisoned => .poisoned
                | _ => if poison then .poisoned else .free
              let out := if nextSlab == .poisoned then .okCompletedPoisoned else .okCompleted
              { state := { s with
                  slabs := s.slabs.set op.slabIdx nextSlab
                  inFlight := rem }
              , outcome := out }
      | _ =>
          { state := s, outcome := .errBadPhase }
  | .poisonSlab slabIdx =>
      match s.slabs[slabIdx]? with
      | none => { state := s, outcome := .errInvalidSlab }
      | some _ =>
          { state := { s with slabs := s.slabs.set slabIdx .poisoned }
          , outcome := .okPoisoned }
  | .crashRestart quiesced =>
      { state := { s with
          slabs := s.slabs.map (recoverSlab quiesced)
          inFlight := []
          submitting := false
          futexWaiters := []
          lastWoken := [] }
      , outcome := .okCrashRecovered }
  | .deinit =>
      { state := { s with
          phase := .deinit
          inFlight := []
          submitting := false
          futexWaiters := []
          lastWoken := [] }
      , outcome := .okDeinit }
  | .futexWait addr tid curVal expVal dl =>
      if curVal != expVal then
        { state := s, outcome := .errFutexValueChanged }
      else
        let w : FutexWaiter := { addr := addr, tid := tid, deadlineNs := dl }
        { state := { s with futexWaiters := s.futexWaiters ++ [w] }
        , outcome := .okFutexWaiting }
  | .futexWakeExact addr n =>
      let (woken, rem) := wakeExactAux addr n s.futexWaiters
      { state := { s with futexWaiters := rem, lastWoken := woken }
      , outcome := .okFutexWoken woken.length }

/-- Execute a finite trace of reactor operations left-to-right. -/
def runOps (s : ReactorState) : List ReactorOp → ReactorState
  | [] => s
  | op :: rest => runOps (step s op).state rest

/-! ### Formal Safety Contract (`IoReactorSpec`) -/

/-- `.static` phase unconditionally rejects heap slab growth and preserves state. -/
def StaticDisallowsHeapAllocSpec : Prop :=
  ∀ (s : ReactorState) (count : Nat),
    s.phase = .static →
    let res := step s (.growSlabPool count)
    res.outcome = .errHeapForbiddenStatic ∧ res.state = s

/-- `OpPool` capacity invariant (`inFlight.length <= opCap`) is preserved across all operations. -/
def OpPoolCapacityBoundedSpec : Prop :=
  ∀ (s : ReactorState) (op : ReactorOp),
    s.inFlight.length ≤ s.opCap →
    (step s op).state.inFlight.length ≤ (step s op).state.opCap

/-- A `.poisoned` slab is monotonically quarantined across every operation (never becomes `.leased` or `.free`). -/
def PoisonedSlabNeverLeasedSpec : Prop :=
  ∀ (s : ReactorState) (op : ReactorOp) (idx : Nat),
    s.slabs[idx]? = some .poisoned →
    (step s op).state.slabs[idx]? = some .poisoned

/-- Submitting against a `.poisoned` slab when ready in `.static` returns `.errSlabPoisoned`. -/
def SubmitPoisonedRejectedSpec : Prop :=
  ∀ (s : ReactorState) (opId : UInt32) (idx : Nat),
    s.phase = .static → s.submitting = false → s.inFlight.length < s.opCap →
    s.slabs[idx]? = some .poisoned →
    (step s (.submitOp opId idx)).outcome = .errSlabPoisoned

/-- Reentrant `submitOp` while `submitting = true` in `.static` is always rejected. -/
def ReentrantSubmitRejectedSpec : Prop :=
  ∀ (s : ReactorState) (opId : UInt32) (idx : Nat),
    s.phase = .static → s.submitting = true →
    let res := step s (.submitOp opId idx)
    res.outcome = .errReentrant ∧ res.state = s

/-- `futexWakeExact addr n` wakes exactly `min n (countAddr waiters addr)` waiters. -/
def FutexWakeExactCountSpec : Prop :=
  ∀ (s : ReactorState) (addr : UInt64) (n : Nat),
    let res := step s (.futexWakeExact addr n)
    res.state.lastWoken.length = Nat.min n (countAddr s.futexWaiters addr) ∧
    res.outcome = .okFutexWoken (Nat.min n (countAddr s.futexWaiters addr)) ∧
    countAddr res.state.futexWaiters addr =
      countAddr s.futexWaiters addr - Nat.min n (countAddr s.futexWaiters addr)

/-- Zero lost wakeups on distinct (even hash-colliding) addresses during `futexWakeExact`. -/
def FutexNoLostWakeupCollisionSpec : Prop :=
  ∀ (s : ReactorState) (addr₁ addr₂ : UInt64) (n : Nat),
    addr₁ ≠ addr₂ →
    countAddr (step s (.futexWakeExact addr₁ n)).state.futexWaiters addr₂ =
      countAddr s.futexWaiters addr₂

/-- Master contract for `IoReactorModel`. -/
def IoReactorSpec : Prop :=
  StaticDisallowsHeapAllocSpec ∧
  OpPoolCapacityBoundedSpec ∧
  PoisonedSlabNeverLeasedSpec ∧
  SubmitPoisonedRejectedSpec ∧
  ReentrantSubmitRejectedSpec ∧
  FutexWakeExactCountSpec ∧
  FutexNoLostWakeupCollisionSpec

end Specs.Models.IoReactorModel
