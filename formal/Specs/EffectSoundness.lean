/-!
# VURO Formal Specification — Effect Lattice & Pure Non-Interference

Read-only contract specification for VURO's algebraic effect lattice
(`pure <= io <= async`) and `effect(pure)` frame/commutativity guarantees
enabling lock-free multi-core and heterogeneous offload auto-parallelization.
-/

namespace Specs.EffectSoundness

/-- VURO effect hierarchy: `pure <= io <= async`. -/
inductive Effect where
  | pure  : Effect
  | io    : Effect
  | async : Effect
  deriving DecidableEq, Repr

/-- Monotonic rank encoding for the effect lattice. -/
def Effect.rank : Effect → Nat
  | .pure  => 0
  | .io    => 1
  | .async => 2

/-- Partial order on effects (`e₁` may be invoked from a context with effect `e₂`). -/
def Effect.le (e₁ e₂ : Effect) : Prop :=
  e₁.rank ≤ e₂.rank

/-- Least upper bound (join) on the effect lattice. -/
def Effect.join : Effect → Effect → Effect
  | .async, _ => .async
  | _, .async => .async
  | .io, _    => .io
  | _, .io    => .io
  | .pure, .pure => .pure

/-- Linear memory addresses modeled as natural numbers. -/
abbrev Addr := Nat

/-- Flat memory store mapping addresses to integer words. -/
abbrev Store := Addr → Int

/-- Predicate characterizing a set of memory addresses. -/
abbrev AddrSet := Addr → Prop

/-- Two address sets are disjoint iff no address belongs to both. -/
def Disjoint (A B : AddrSet) : Prop :=
  ∀ a : Addr, ¬ (A a ∧ B a)

/--
Abstract `effect(pure)` operation characterized by its read-set, write-set,
and deterministic store transition satisfying:
1. Frame preservation (`preserves_outside`): addresses outside `writes` are untouched.
2. Footprint locality (`depends_only_on_footprint`): outputs in `writes` depend solely
   on values in `reads ∪ writes` (capturing both unconditional and conditional updates
   such as `table.where(b -> cond).update(b -> { ... })`).
-/
structure PureOp where
  reads  : AddrSet
  writes : AddrSet
  step   : Store → Store
  preserves_outside :
    ∀ (s : Store) (a : Addr), ¬ writes a → step s a = s a
  depends_only_on_footprint :
    ∀ (s₁ s₂ : Store),
      (∀ a : Addr, (reads a ∨ writes a) → s₁ a = s₂ a) →
      ∀ (w : Addr), writes w → step s₁ w = step s₂ w

/-- Execute a `PureOp` against a memory store. -/
def run (op : PureOp) (s : Store) : Store :=
  op.step s

/-- Non-interference condition between two pure operations (no WAW, RAW, or WAR hazards). -/
def DisjointOps (op₁ op₂ : PureOp) : Prop :=
  Disjoint op₁.writes op₂.writes ∧
  Disjoint op₁.writes op₂.reads ∧
  Disjoint op₂.writes op₁.reads

/-- Concrete pure expression AST modeling side-effect-free VURO scalar expressions. -/
inductive PureExpr where
  | const (v : Int) : PureExpr
  | load  (a : Addr) : PureExpr
  | add   (e₁ e₂ : PureExpr) : PureExpr
  | sub   (e₁ e₂ : PureExpr) : PureExpr
  | mul   (e₁ e₂ : PureExpr) : PureExpr
  deriving Repr, DecidableEq

/-- Deterministic evaluation of a pure expression on a store. -/
def evalExpr (s : Store) : PureExpr → Int
  | .const v    => v
  | .load a     => s a
  | .add e₁ e₂  => evalExpr s e₁ + evalExpr s e₂
  | .sub e₁ e₂  => evalExpr s e₁ - evalExpr s e₂
  | .mul e₁ e₂  => evalExpr s e₁ * evalExpr s e₂

/-- Syntactic read-set of a pure expression. -/
def exprReads : PureExpr → AddrSet
  | .const _    => fun _ => False
  | .load a     => fun x => x = a
  | .add e₁ e₂  => fun x => exprReads e₁ x ∨ exprReads e₂ x
  | .sub e₁ e₂  => fun x => exprReads e₁ x ∨ exprReads e₂ x
  | .mul e₁ e₂  => fun x => exprReads e₁ x ∨ exprReads e₂ x

/-- Concrete pure statement AST modeling VURO `effect(pure)` columnar kernel bodies. -/
inductive PureStmt where
  | nop : PureStmt
  | write (dst : Addr) (rhs : PureExpr) : PureStmt
  | seq   (st₁ st₂ : PureStmt) : PureStmt
  | branch (cond : PureExpr) (onNonZero onZero : PureStmt) : PureStmt
  deriving Repr, DecidableEq

/-- Functional single-address update of a store. -/
def storeUpdate (s : Store) (dst : Addr) (val : Int) : Store :=
  fun a => if a = dst then val else s a

/-- Deterministic operational semantics of `PureStmt`. -/
def evalStmt : PureStmt → Store → Store
  | .nop, s => s
  | .write dst rhs, s => storeUpdate s dst (evalExpr s rhs)
  | .seq st₁ st₂, s => evalStmt st₂ (evalStmt st₁ s)
  | .branch cond t f, s =>
      if evalExpr s cond ≠ 0 then evalStmt t s else evalStmt f s

/-- Syntactic read-set of a pure statement. -/
def stmtReads : PureStmt → AddrSet
  | .nop => fun _ => False
  | .write _ rhs => exprReads rhs
  | .seq st₁ st₂ => fun x => stmtReads st₁ x ∨ stmtReads st₂ x
  | .branch cond t f => fun x => exprReads cond x ∨ stmtReads t x ∨ stmtReads f x

/-- Syntactic write-set of a pure statement. -/
def stmtWrites : PureStmt → AddrSet
  | .nop => fun _ => False
  | .write dst _ => fun x => x = dst
  | .seq st₁ st₂ => fun x => stmtWrites st₁ x ∨ stmtWrites st₂ x
  | .branch _ t f => fun x => stmtWrites t x ∨ stmtWrites f x

/-! ### Read-Only Formal Contract Specifications -/

def EffectLeReflSpec : Prop :=
  ∀ e : Effect, Effect.le e e

def EffectLeTransSpec : Prop :=
  ∀ e₁ e₂ e₃ : Effect, Effect.le e₁ e₂ → Effect.le e₂ e₃ → Effect.le e₁ e₃

def EffectLeAntisymSpec : Prop :=
  ∀ e₁ e₂ : Effect, Effect.le e₁ e₂ → Effect.le e₂ e₁ → e₁ = e₂

def PureCallsOnlyPureSpec : Prop :=
  ∀ e : Effect, Effect.le e .pure → e = .pure

def EffectJoinLubSpec : Prop :=
  ∀ e₁ e₂ u : Effect, (Effect.le e₁ u ∧ Effect.le e₂ u) ↔ Effect.le (Effect.join e₁ e₂) u

def PureFramePreservationSpec : Prop :=
  ∀ (op : PureOp) (s : Store) (a : Addr), ¬ op.writes a → run op s a = s a

def PureStmtFramePreservationSpec : Prop :=
  ∀ (st : PureStmt) (s : Store) (a : Addr), ¬ stmtWrites st a → evalStmt st s a = s a

def PureDisjointCommuteSpec : Prop :=
  ∀ (op₁ op₂ : PureOp) (s : Store),
    DisjointOps op₁ op₂ →
    run op₂ (run op₁ s) = run op₁ (run op₂ s)

def PureStmtDisjointCommuteSpec : Prop :=
  ∀ (st₁ st₂ : PureStmt) (s : Store),
    Disjoint (stmtWrites st₁) (stmtWrites st₂) →
    Disjoint (stmtWrites st₁) (stmtReads st₂) →
    Disjoint (stmtWrites st₂) (stmtReads st₁) →
    evalStmt st₂ (evalStmt st₁ s) = evalStmt st₁ (evalStmt st₂ s)

/-- Master contract for VURO effect soundness & parallel commutativity. -/
def EffectSoundnessSpec : Prop :=
  EffectLeReflSpec ∧
  EffectLeTransSpec ∧
  EffectLeAntisymSpec ∧
  PureCallsOnlyPureSpec ∧
  EffectJoinLubSpec ∧
  PureFramePreservationSpec ∧
  PureStmtFramePreservationSpec ∧
  PureDisjointCommuteSpec ∧
  PureStmtDisjointCommuteSpec

end Specs.EffectSoundness
