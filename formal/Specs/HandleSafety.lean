/-!
# VURO Formal Specification — Generational `Pool<T>` / `Handle<T>` Memory Safety

Read-only contract specification proving:
1. Zero Use-After-Free (UAF): freeing a handle immediately invalidates lookup.
2. Zero ABA bugs: re-allocating the exact same slot (with `gen + 1`) or executing
   any subsequent trace of allocations/frees never validates a previously freed handle.
3. Frame safety: freeing or allocating a slot preserves all other live handles.
-/

namespace Specs.HandleSafety

/-- A single generational slot in a `Pool<T>` arena. -/
structure Slot (α : Type) where
  occupied : Bool
  gen      : Nat
  value    : Option α
  deriving Repr, DecidableEq

/-- Generational arena backing `Pool<T>`. -/
abbrev Pool (α : Type) := List (Slot α)

/-- 64-bit conceptual generational handle (`u32 idx + u32 gen` in runtime). -/
structure Handle where
  idx : Nat
  gen : Nat
  deriving Repr, DecidableEq

/-- Safe checked lookup: returns `some v` iff slot `h.idx` is occupied with matching `gen`. -/
def poolGet {α : Type} (p : Pool α) (h : Handle) : Option α :=
  match p[h.idx]? with
  | some slot =>
      if slot.occupied && slot.gen == h.gen then slot.value else none
  | none => none

/-- Transition a live slot to free: clears `occupied` and `value`, strictly increments `gen`. -/
def freeSlot {α : Type} (slot : Slot α) : Slot α :=
  { occupied := false, gen := slot.gen + 1, value := none }

/-- Free handle `h` if currently live; no-op on stale or out-of-bounds handles. -/
def poolFree {α : Type} (p : Pool α) (h : Handle) : Pool α :=
  match p[h.idx]? with
  | some slot =>
      if slot.occupied && slot.gen == h.gen then
        p.set h.idx (freeSlot slot)
      else
        p
  | none => p

/-- Occupy a free slot while preserving its monotonically incremented generation. -/
def allocSlot {α : Type} (slot : Slot α) (v : α) : Slot α :=
  { occupied := true, gen := slot.gen, value := some v }

/-- Scan for the first unoccupied slot starting at offset `i`. -/
def findFreeSlotAux {α : Type} : Pool α → Nat → Option Nat
  | [], _ => none
  | s :: rest, i =>
      if !s.occupied then some i
      else findFreeSlotAux rest (i + 1)

/-- Find the lowest-index unoccupied slot in `p`, if any. -/
def findFreeSlot {α : Type} (p : Pool α) : Option Nat :=
  findFreeSlotAux p 0

/-- Allocate `v` into the first free slot (preserving its `gen`), or append a fresh slot. -/
def poolAlloc {α : Type} (p : Pool α) (v : α) : Pool α × Handle :=
  match findFreeSlot p with
  | some idx =>
      match p[idx]? with
      | some s => (p.set idx (allocSlot s v), { idx := idx, gen := s.gen })
      | none   =>
          (p ++ [{ occupied := true, gen := 0, value := some v }], { idx := p.length, gen := 0 })
  | none =>
      (p ++ [{ occupied := true, gen := 0, value := some v }], { idx := p.length, gen := 0 })

/--
Deterministic same-slot reuse (models LIFO freelist pop of `idx`):
if slot `idx` exists and is free, occupies it with `v` at its current `gen`;
otherwise falls back to `poolAlloc`.
-/
def poolReallocAt {α : Type} (p : Pool α) (idx : Nat) (v : α) : Pool α × Handle :=
  match p[idx]? with
  | some s =>
      if !s.occupied then
        (p.set idx (allocSlot s v), { idx := idx, gen := s.gen })
      else
        poolAlloc p v
  | none => poolAlloc p v

/-- Observable pool operations for trace-level ABA immunity. -/
inductive PoolOp (α : Type) where
  | alloc (v : α) : PoolOp α
  | reallocAt (idx : Nat) (v : α) : PoolOp α
  | free (h : Handle) : PoolOp α
  deriving Repr, DecidableEq

/-- Execute a single pool operation. -/
def stepPoolOp {α : Type} (p : Pool α) : PoolOp α → Pool α
  | .alloc v => (poolAlloc p v).1
  | .reallocAt idx v => (poolReallocAt p idx v).1
  | .free h => poolFree p h

/-- Execute a finite trace of pool operations left-to-right. -/
def runPoolOps {α : Type} (p : Pool α) : List (PoolOp α) → Pool α
  | [] => p
  | op :: rest => runPoolOps (stepPoolOp p op) rest

/-- Predicate asserting that handle `h` refers to a currently live slot in `p`. -/
def IsLive {α : Type} (p : Pool α) (h : Handle) : Prop :=
  ∃ s : Slot α, p[h.idx]? = some s ∧ s.occupied = true ∧ s.gen = h.gen

/-! ### Read-Only Formal Contract Specifications -/

/-- Zero Use-After-Free: freeing `h` unconditionally invalidates `poolGet` on `h`. -/
def FreeInvalidatesHandleSpec : Prop :=
  ∀ (α : Type) (p : Pool α) (h : Handle),
    poolGet (poolFree p h) h = none

/--
Zero ABA on exact same-slot reuse: after freeing a live handle `h`, re-allocating
the exact same slot `h.idx` with a new value `v` produces a valid handle at `gen + 1`
returning `some v`, while the old stale handle `h = { idx, gen }` still returns `none`.
-/
def ReallocRejectsStaleHandleSpec : Prop :=
  ∀ (α : Type) (p : Pool α) (h : Handle) (v : α),
    IsLive p h →
    let p1 := poolFree p h
    let res := poolReallocAt p1 h.idx v
    poolGet res.1 h = none ∧
    poolGet res.1 res.2 = some v ∧
    res.2.idx = h.idx ∧
    res.2.gen = h.gen + 1

/-- Automatic freelist allocation after free yields a live new handle while rejecting `h`. -/
def AllocAfterFreeRejectsStaleHandleSpec : Prop :=
  ∀ (α : Type) (p : Pool α) (h : Handle) (v : α),
    IsLive p h →
    let res := poolAlloc (poolFree p h) v
    poolGet res.1 h = none ∧
    poolGet res.1 res.2 = some v

/-- Permanent ABA immunity across arbitrary sequences of allocations, reuses, and frees. -/
def AbaPermanentImmunitySpec : Prop :=
  ∀ (α : Type) (p : Pool α) (h : Handle) (ops : List (PoolOp α)),
    IsLive p h →
    poolGet (runPoolOps (poolFree p h) ops) h = none

/-- Freeing a handle never disturbs any distinct slot index. -/
def FreePreservesOtherHandlesSpec : Prop :=
  ∀ (α : Type) (p : Pool α) (h₁ h₂ : Handle),
    h₁.idx ≠ h₂.idx →
    poolGet (poolFree p h₁) h₂ = poolGet p h₂

/-- Allocating a new value never invalidates or alters any already-live handle. -/
def AllocPreservesLiveHandlesSpec : Prop :=
  ∀ (α : Type) (p : Pool α) (v : α) (h : Handle),
    poolGet p h ≠ none →
    poolGet (poolAlloc p v).1 h = poolGet p h

/-- Master contract for VURO generational handle safety. -/
def HandleSafetySpec : Prop :=
  FreeInvalidatesHandleSpec ∧
  ReallocRejectsStaleHandleSpec ∧
  AllocAfterFreeRejectsStaleHandleSpec ∧
  AbaPermanentImmunitySpec ∧
  FreePreservesOtherHandlesSpec ∧
  AllocPreservesLiveHandlesSpec

end Specs.HandleSafety
