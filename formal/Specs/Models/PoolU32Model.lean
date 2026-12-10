/-!
# VURO Finite-Width Model 1 — `PoolU32Model` (Gap G02)

Finite `UInt32` generational handle table with 4 slot states (`free`, `live`,
`zapped`, `retired`), sentinel `RETIRED_GEN = 0xFFFFFFFF`, runtime `TagRange`
validation, out-of-band host `zap` revocation, and permanent retirement at
`RETIRED_GEN` (eliminating 32-bit wraparound ABA).
-/

namespace Specs.Models.PoolU32Model

/-- Generation sentinel: slots reaching `RETIRED_GEN` retire permanently and never wrap. -/
def RETIRED_GEN : UInt32 := 0xFFFFFFFF

/-- Highest live generation before permanent retirement (`0xFFFFFFFE`). -/
def PENULTIMATE_GEN : UInt32 := 0xFFFFFFFE

/-- Closed runtime type-tag range (`tagLo <= tag && tag <= tagHi`). -/
structure TagRange where
  lo : UInt16
  hi : UInt16
  deriving Repr, DecidableEq

/-- Returns `true` iff `tag` lies within `[lo, hi]`. -/
def TagRange.contains (r : TagRange) (tag : UInt16) : Bool :=
  r.lo <= tag && tag <= r.hi

/-- Four-state lifecycle of a finite-width generational table slot. -/
inductive SlotState where
  | free    : SlotState
  | live    : SlotState
  | zapped  : SlotState
  | retired : SlotState
  deriving Repr, DecidableEq

/-- Finite-width slot entry in `PoolU32`. -/
structure SlotU32 where
  state   : SlotState
  gen     : UInt32
  tag     : UInt16
  payload : UInt64
  deriving Repr, DecidableEq

/-- Handle carrying finite `UInt32` index/generation plus runtime `UInt16` type tag. -/
structure HandleU32 where
  idx : UInt32
  gen : UInt32
  tag : UInt16
  deriving Repr, DecidableEq

/-- Bounded finite-width generational handle table. -/
structure PoolU32 where
  slots    : List SlotU32
  maxSlots : Nat
  deriving Repr, DecidableEq

/-- Deterministic transition outcomes for lock-step oracle verification. -/
inductive PoolOutcome where
  | okAlloc (h : HandleU32)       : PoolOutcome
  | okGet (payload : UInt64)      : PoolOutcome
  | okFreed                       : PoolOutcome
  | okRetired                     : PoolOutcome
  | okZapped                      : PoolOutcome
  | okReclaimed                   : PoolOutcome
  | errFull                       : PoolOutcome
  | errOutOfBounds                : PoolOutcome
  | errNotLive (st : SlotState)   : PoolOutcome
  | errGenMismatch                : PoolOutcome
  | errTagMismatch                : PoolOutcome
  | errNotZapped (st : SlotState) : PoolOutcome
  deriving Repr, DecidableEq

/-- Observable monotonic operations on `PoolU32`. -/
inductive PoolOp where
  | alloc (tag : UInt16) (payload : UInt64) : PoolOp
  | get (h : HandleU32) (range : TagRange)  : PoolOp
  | free (h : HandleU32)                    : PoolOp
  | zap (idx : UInt32)                      : PoolOp
  | reclaim (idx : UInt32)                  : PoolOp
  deriving Repr, DecidableEq

/-- Result pair `(nextState, outcome)` for a single step. -/
structure StepResult where
  pool    : PoolU32
  outcome : PoolOutcome
  deriving Repr, DecidableEq

/-- Construct an empty pool with capacity `maxSlots`. -/
def PoolU32.empty (maxSlots : Nat) : PoolU32 :=
  { slots := [], maxSlots := maxSlots }

/-- Advance generation monotonically; permanently retire once reaching `RETIRED_GEN`. -/
def bumpOrRetire (g : UInt32) (nextNonRetired : SlotState) : SlotState × UInt32 :=
  if g >= PENULTIMATE_GEN then
    (.retired, RETIRED_GEN)
  else
    (nextNonRetired, g + 1)

/-- Locate the lowest-index reusable `.free` slot (never `.live`, `.zapped`, or `.retired`). -/
def findFreeSlotAux : List SlotU32 → Nat → Option Nat
  | [], _ => none
  | s :: rest, i =>
      if s.state == .free && s.gen < RETIRED_GEN then some i
      else findFreeSlotAux rest (i + 1)

/-- Find the lowest-index allocatable slot in `slots`. -/
def findFreeSlot (slots : List SlotU32) : Option Nat :=
  findFreeSlotAux slots 0

/-- Allocate into an existing `.free` slot (keeping its monotonic `gen`), or append if `< maxSlots`. -/
def poolAlloc (p : PoolU32) (tag : UInt16) (payload : UInt64) : StepResult :=
  match findFreeSlot p.slots with
  | some idx =>
      match p.slots[idx]? with
      | some s =>
          let s' : SlotU32 := { state := .live, gen := s.gen, tag := tag, payload := payload }
          let h : HandleU32 := { idx := UInt32.ofNat idx, gen := s.gen, tag := tag }
          { pool := { p with slots := p.slots.set idx s' }, outcome := .okAlloc h }
      | none =>
          { pool := p, outcome := .errFull }
  | none =>
      if p.slots.length < p.maxSlots && p.slots.length < UInt32.size then
        let idx := p.slots.length
        let s' : SlotU32 := { state := .live, gen := 0, tag := tag, payload := payload }
        let h : HandleU32 := { idx := UInt32.ofNat idx, gen := 0, tag := tag }
        { pool := { p with slots := p.slots ++ [s'] }, outcome := .okAlloc h }
      else
        { pool := p, outcome := .errFull }

/-- Checked lookup validating index bounds, `.live` state, `UInt32` generation, handle tag, and `TagRange`. -/
def poolGet (p : PoolU32) (h : HandleU32) (range : TagRange) : PoolOutcome :=
  match p.slots[h.idx.toNat]? with
  | none => .errOutOfBounds
  | some s =>
      if s.state != .live then .errNotLive s.state
      else if s.gen != h.gen then .errGenMismatch
      else if s.tag != h.tag || !range.contains s.tag then .errTagMismatch
      else .okGet s.payload

/-- Free handle `h` if live with matching `gen` and `tag`; retire permanently at `RETIRED_GEN`. -/
def poolFree (p : PoolU32) (h : HandleU32) : StepResult :=
  match p.slots[h.idx.toNat]? with
  | none => { pool := p, outcome := .errOutOfBounds }
  | some s =>
      if s.state != .live then { pool := p, outcome := .errNotLive s.state }
      else if s.gen != h.gen then { pool := p, outcome := .errGenMismatch }
      else if s.tag != h.tag then { pool := p, outcome := .errTagMismatch }
      else
        let (st', g') := bumpOrRetire s.gen .free
        let s' : SlotU32 := { state := st', gen := g', tag := 0, payload := 0 }
        let out := if st' == .retired then .okRetired else .okFreed
        { pool := { p with slots := p.slots.set h.idx.toNat s' }, outcome := out }

/-- Host out-of-band `zap`: revokes a `.live` slot without requiring handle generation/tag. -/
def poolZap (p : PoolU32) (idx : UInt32) : StepResult :=
  match p.slots[idx.toNat]? with
  | none => { pool := p, outcome := .errOutOfBounds }
  | some s =>
      if s.state != .live then { pool := p, outcome := .errNotLive s.state }
      else
        let (st', g') := bumpOrRetire s.gen .zapped
        let s' : SlotU32 := { state := st', gen := g', tag := 0, payload := 0 }
        let out := if st' == .retired then .okRetired else .okZapped
        { pool := { p with slots := p.slots.set idx.toNat s' }, outcome := out }

/-- Host explicit reclaim transitioning `.zapped` back to `.free` (preserving bumped `gen`). -/
def poolReclaim (p : PoolU32) (idx : UInt32) : StepResult :=
  match p.slots[idx.toNat]? with
  | none => { pool := p, outcome := .errOutOfBounds }
  | some s =>
      if s.state != .zapped then { pool := p, outcome := .errNotZapped s.state }
      else if s.gen >= RETIRED_GEN then
        let s' : SlotU32 := { state := .retired, gen := RETIRED_GEN, tag := 0, payload := 0 }
        { pool := { p with slots := p.slots.set idx.toNat s' }, outcome := .okRetired }
      else
        let s' : SlotU32 := { state := .free, gen := s.gen, tag := 0, payload := 0 }
        { pool := { p with slots := p.slots.set idx.toNat s' }, outcome := .okReclaimed }

/-- Single transition step on `PoolU32`. -/
def step (p : PoolU32) : PoolOp → StepResult
  | .alloc tag payload => poolAlloc p tag payload
  | .get h range       => { pool := p, outcome := poolGet p h range }
  | .free h            => poolFree p h
  | .zap idx           => poolZap p idx
  | .reclaim idx       => poolReclaim p idx

/-- Execute a finite trace of pool operations left-to-right. -/
def runOps (p : PoolU32) : List PoolOp → PoolU32
  | [] => p
  | op :: rest => runOps (step p op).pool rest

/-- Structural invariant: a slot is `.retired` iff its finite `UInt32` generation is `RETIRED_GEN`. -/
def PoolWF (p : PoolU32) : Prop :=
  ∀ (i : Nat) (s : SlotU32), p.slots[i]? = some s → (s.state = .retired ↔ s.gen = RETIRED_GEN)

/-- Predicate asserting handle `h` matches a currently `.live` slot in `p`. -/
def IsLive (p : PoolU32) (h : HandleU32) : Prop :=
  ∃ s : SlotU32, p.slots[h.idx.toNat]? = some s ∧ s.state = .live ∧ s.gen = h.gen ∧ s.tag = h.tag

/-- Predicate asserting `outcome` is a successful `okGet`. -/
def isOkGet : PoolOutcome → Bool
  | .okGet _ => true
  | _        => false

/-! ### Formal Safety Contract (`PoolU32Spec`) -/

/-- Well-formedness is preserved by every operation. -/
def PoolWfPreservedSpec : Prop :=
  ∀ (p : PoolU32) (op : PoolOp), PoolWF p → PoolWF (step p op).pool

/-- Generations are monotonically non-decreasing in `UInt32` (zero wraparound). -/
def PoolGenMonotoneSpec : Prop :=
  ∀ (p : PoolU32) (op : PoolOp) (i : Nat) (s : SlotU32),
    PoolWF p → p.slots[i]? = some s →
    ∃ s' : SlotU32, (step p op).pool.slots[i]? = some s' ∧ s.gen.toNat ≤ s'.gen.toNat

/-- Zero UAF after `free`: lookup on `h` unconditionally fails for any `TagRange`. -/
def PoolZeroUafAfterFreeSpec : Prop :=
  ∀ (p : PoolU32) (h : HandleU32) (r : TagRange),
    isOkGet (poolGet (poolFree p h).pool h r) = false

/-- Zero UAF after host `zap`: lookup on `h` unconditionally fails for any `TagRange`. -/
def PoolZeroUafAfterZapSpec : Prop :=
  ∀ (p : PoolU32) (h : HandleU32) (r : TagRange),
    isOkGet (poolGet (poolZap p h.idx).pool h r) = false

/-- Permanent retirement at `gen = 0xFFFFFFFE -> 0xFFFFFFFF`: retired slots never become live again. -/
def PoolRetirePermanentSpec : Prop :=
  ∀ (p : PoolU32) (h : HandleU32) (ops : List PoolOp),
    PoolWF p → IsLive p h → h.gen = PENULTIMATE_GEN →
    let p1 := (poolFree p h).pool
    ∃ s1 s2 : SlotU32,
      p1.slots[h.idx.toNat]? = some s1 ∧ s1.state = .retired ∧ s1.gen = RETIRED_GEN ∧
      (runOps p1 ops).slots[h.idx.toNat]? = some s2 ∧ s2.state = .retired ∧ s2.gen = RETIRED_GEN

/-- Zero ABA across arbitrary operation traces after `free`, even at `gen = 0xFFFFFFFE`. -/
def PoolZeroAbaAfterFreeSpec : Prop :=
  ∀ (p : PoolU32) (h : HandleU32) (ops : List PoolOp) (r : TagRange),
    PoolWF p → IsLive p h →
    isOkGet (poolGet (runOps (poolFree p h).pool ops) h r) = false

/-- Zero ABA across arbitrary operation traces after host `zap`, even at `gen = 0xFFFFFFFE`. -/
def PoolZeroAbaAfterZapSpec : Prop :=
  ∀ (p : PoolU32) (h : HandleU32) (ops : List PoolOp) (r : TagRange),
    PoolWF p → IsLive p h →
    isOkGet (poolGet (runOps (poolZap p h.idx).pool ops) h r) = false

/-- Any `TagRange` mismatch is unconditionally rejected. -/
def PoolTagRangeRejectedSpec : Prop :=
  ∀ (p : PoolU32) (h : HandleU32) (r : TagRange),
    r.contains h.tag = false →
    isOkGet (poolGet p h r) = false

/-- Master contract for `PoolU32Model`. -/
def PoolU32Spec : Prop :=
  PoolWfPreservedSpec ∧
  PoolGenMonotoneSpec ∧
  PoolZeroUafAfterFreeSpec ∧
  PoolZeroUafAfterZapSpec ∧
  PoolRetirePermanentSpec ∧
  PoolZeroAbaAfterFreeSpec ∧
  PoolZeroAbaAfterZapSpec ∧
  PoolTagRangeRejectedSpec

end Specs.Models.PoolU32Model
