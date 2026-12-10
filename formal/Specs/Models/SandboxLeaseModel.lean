/-!
# VURO Finite-Width Model 4 — `SandboxLeaseModel` (Gaps G01, G03, G04, G05, G06, G13)

Combines VURO sandbox isolation, quotas, cooperative interrupts, and external buffers:
1. Out-of-band metadata & `PROT_NONE` guard-page disjointness (G01).
2. Per-sandbox memory quota (`usedBytes <= hardLimit`, `softLimit`, bounded reclaim
   retries `<= 2`, atomic rollback on `errQuotaExceeded`) (G04).
3. Lock-free `VuroStackGuard` (`activeLimit ∈ {realLimit, kInterruptLimit}`),
   `InterruptLevel` lattice (`terminateOnly <= noHeapWrites <= anyEffect`),
   non-swallowable `TryFrame` termination propagation while `callDepth > 0`,
   and 3-bit `DisallowReentryScope` (G03, G06).
4. `ExternalBufferLease` (`attached`, `pinned`, `detached`, `outOfBounds`,
   `shared`, `immutable`), `activeLeases` refcount guarding `detach`/`resize`/`wasmGrow`
   (64 KiB page cap `<= 65536`, 4 GiB no-overflow), `len == 0` immediate disposal,
   and `shared` atomic-only rule (mut-slice forbidden) (G05, G13).
-/

namespace Specs.Models.SandboxLeaseModel

/-- Lock-free interrupt sentinel (`UINT64_MAX`): forces `sp < activeLimit` slow path. -/
def kInterruptLimit : UInt64 := 0xFFFFFFFFFFFFFFFF

/-- Wasm linear memory page size (64 KiB). -/
def WASM_PAGE_BYTES : UInt64 := 65536

/-- Wasm 32-bit linear memory maximum page count (`65536 * 64 KiB = 4 GiB`). -/
def WASM_MAX_PAGES : UInt64 := 65536

/-- Maximum bounded memory reclaim retries per allocation attempt. -/
def MAX_RECLAIM_RETRIES : Nat := 2

/-- Three-level interrupt lattice (`terminateOnly <= noHeapWrites <= anyEffect`). -/
inductive InterruptLevel where
  | terminateOnly : InterruptLevel
  | noHeapWrites  : InterruptLevel
  | anyEffect     : InterruptLevel
  deriving Repr, DecidableEq

/-- Monotonic rank for `InterruptLevel`. -/
def InterruptLevel.rank : InterruptLevel → Nat
  | .terminateOnly => 0
  | .noHeapWrites  => 1
  | .anyEffect     => 2

/-- Partial order on `InterruptLevel`. -/
def InterruptLevel.le (a b : InterruptLevel) : Prop :=
  a.rank ≤ b.rank

/-- Meet (strongest / most restrictive interrupt wins). -/
def InterruptLevel.strongest (a b : InterruptLevel) : InterruptLevel :=
  if a.rank <= b.rank then a else b

/-- Six-state lifecycle of an external or Wasm backing buffer. -/
inductive BufferState where
  | attached    : BufferState
  | pinned      : BufferState
  | detached    : BufferState
  | outOfBounds : BufferState
  | shared      : BufferState
  | immutable   : BufferState
  deriving Repr, DecidableEq

/-- Combined state of a single VURO sandbox + stack guard + external buffer lease. -/
structure SandboxState where
  -- G01: Out-of-band metadata + guard page layout (`metaEnd <= guardStart <= guardEnd <= payloadStart`)
  metaEnd          : UInt64
  guardStart       : UInt64
  guardEnd         : UInt64
  payloadStart     : UInt64
  -- G04: Per-sandbox memory quota
  usedBytes        : UInt64
  softLimit        : UInt64
  hardLimit        : UInt64
  reclaimRetries   : Nat
  -- G03 / G06: Stack guard, interrupts, termination & 3-bit reentry scope
  realLimit        : UInt64
  activeLimit      : UInt64
  interruptPending : Bool
  interruptLevel   : InterruptLevel
  terminating      : Bool
  callDepth        : Nat
  tryDepth         : Nat
  reentryMask      : UInt8
  -- G05 / G13: ExternalBufferLease & Wasm memory.grow
  bufState         : BufferState
  bufByteLen       : UInt64
  bufMaxPages      : UInt64
  activeLeases     : Nat
  detachEpoch      : UInt64
  deriving Repr, DecidableEq

/-- Deterministic transition outcomes. -/
inductive SandboxOutcome where
  | okAlloc                  : SandboxOutcome
  | okAllocSoftPressure      : SandboxOutcome
  | okAllocAfterReclaim      : SandboxOutcome
  | okFreed                  : SandboxOutcome
  | okPayloadAccess          : SandboxOutcome
  | okInterruptArmed         : SandboxOutcome
  | okInterruptCleared       : SandboxOutcome
  | okCallEntered            : SandboxOutcome
  | okCallExited             : SandboxOutcome
  | okTryPushed              : SandboxOutcome
  | okTryPopped              : SandboxOutcome
  | okPropagateTermination   : SandboxOutcome
  | okTerminationReset       : SandboxOutcome
  | okReentryMaskUpdated     : SandboxOutcome
  | okLeaseAcquired          : SandboxOutcome
  | okZeroLenImmediate       : SandboxOutcome
  | okLeaseReleased          : SandboxOutcome
  | okDetached               : SandboxOutcome
  | okResized                : SandboxOutcome
  | okWasmGrown              : SandboxOutcome
  | errQuotaExceeded         : SandboxOutcome
  | errGuardPageViolation    : SandboxOutcome
  | errTerminationActive     : SandboxOutcome
  | errReentryForbidden      : SandboxOutcome
  | errNoActiveCall          : SandboxOutcome
  | errNoTryFrame            : SandboxOutcome
  | errCallStackNotUnwound   : SandboxOutcome
  | errBufDetached           : SandboxOutcome
  | errBufOob                : SandboxOutcome
  | errSharedNoMutSlice      : SandboxOutcome
  | errImmutableNoMut        : SandboxOutcome
  | errNoActiveLease         : SandboxOutcome
  | errLeasesActive          : SandboxOutcome
  | errCannotDetach          : SandboxOutcome
  | errCannotResize          : SandboxOutcome
  | errResizeExceedsMax      : SandboxOutcome
  | errWasmPageLimit         : SandboxOutcome
  deriving Repr, DecidableEq

/-- Operations on `SandboxLeaseModel`. -/
inductive SandboxOp where
  | allocBytes (bytes reclaimable : UInt64)   : SandboxOp
  | freeBytes (bytes : UInt64)                : SandboxOp
  | accessPayload (addr len : UInt64)         : SandboxOp
  | requestInterrupt (lvl : InterruptLevel)   : SandboxOp
  | clearInterrupt                            : SandboxOp
  | enterCall                                 : SandboxOp
  | exitCall                                  : SandboxOp
  | pushTryFrame                              : SandboxOp
  | popTryFrame (trySwallow : Bool)           : SandboxOp
  | resetTermination                          : SandboxOp
  | setReentryBits (bits : UInt8)             : SandboxOp
  | acquireLease (wantMut : Bool)             : SandboxOp
  | releaseLease                              : SandboxOp
  | detachBuffer                              : SandboxOp
  | resizeBuffer (newLen : UInt64)            : SandboxOp
  | wasmGrow (deltaPages : UInt64)            : SandboxOp
  deriving Repr, DecidableEq

/-- Result pair `(nextState, outcome)` for a single step. -/
structure StepResult where
  state   : SandboxState
  outcome : SandboxOutcome
  deriving Repr, DecidableEq

/-- Construct a well-formed default sandbox state. -/
def SandboxState.mkDefault
    (softLimit hardLimit : UInt64)
    (bufState : BufferState) (bufByteLen bufMaxPages : UInt64) : SandboxState :=
  let cappedPages := if bufMaxPages <= WASM_MAX_PAGES then bufMaxPages else WASM_MAX_PAGES
  let maxBytes := cappedPages * WASM_PAGE_BYTES
  let clampedLen := if bufByteLen <= maxBytes then bufByteLen else maxBytes
  let clampedSoft := if softLimit <= hardLimit then softLimit else hardLimit
  { metaEnd := 0x00001000
  , guardStart := 0x00001000
  , guardEnd := 0x00002000
  , payloadStart := 0x00002000
  , usedBytes := 0
  , softLimit := clampedSoft
  , hardLimit := hardLimit
  , reclaimRetries := 0
  , realLimit := 0x00010000
  , activeLimit := 0x00010000
  , interruptPending := false
  , interruptLevel := .anyEffect
  , terminating := false
  , callDepth := 0
  , tryDepth := 0
  , reentryMask := 0
  , bufState := bufState
  , bufByteLen := clampedLen
  , bufMaxPages := cappedPages
  , activeLeases := 0
  , detachEpoch := 0 }

/-- Master structural well-formedness invariant for `SandboxState`. -/
def SandboxWF (s : SandboxState) : Prop :=
  s.metaEnd.toNat ≤ s.guardStart.toNat ∧
  s.guardStart.toNat ≤ s.guardEnd.toNat ∧
  s.guardEnd.toNat ≤ s.payloadStart.toNat ∧
  s.usedBytes.toNat ≤ s.hardLimit.toNat ∧
  s.reclaimRetries ≤ MAX_RECLAIM_RETRIES ∧
  (s.activeLimit = s.realLimit ∨ s.activeLimit = kInterruptLimit) ∧
  s.reentryMask.toNat < 8 ∧
  s.bufMaxPages.toNat ≤ WASM_MAX_PAGES.toNat ∧
  s.bufByteLen.toNat ≤ WASM_MAX_PAGES.toNat * WASM_PAGE_BYTES.toNat

/-- Execute a single transition step on `SandboxLeaseModel`. -/
def step (s : SandboxState) : SandboxOp → StepResult
  | .allocBytes bytes reclaimable =>
      if (s.reentryMask &&& 0x02) != 0 then
        { state := s, outcome := .errReentryForbidden }
      else if bytes <= s.hardLimit - s.usedBytes then
        let nextUsed := s.usedBytes + bytes
        let out := if nextUsed > s.softLimit then .okAllocSoftPressure else .okAlloc
        { state := { s with usedBytes := nextUsed, reclaimRetries := 0 }
        , outcome := out }
      else
        let reclaimed := if reclaimable <= s.usedBytes then reclaimable else s.usedBytes
        let afterReclaim := s.usedBytes - reclaimed
        if s.reclaimRetries < MAX_RECLAIM_RETRIES && bytes <= s.hardLimit - afterReclaim then
          { state := { s with
              usedBytes := afterReclaim + bytes
              reclaimRetries := s.reclaimRetries + 1 }
          , outcome := .okAllocAfterReclaim }
        else
          -- Atomic rollback: `usedBytes` is completely unchanged on `errQuotaExceeded`.
          let nextRetries := if s.reclaimRetries < MAX_RECLAIM_RETRIES then s.reclaimRetries + 1 else MAX_RECLAIM_RETRIES
          { state := { s with reclaimRetries := nextRetries }
          , outcome := .errQuotaExceeded }
  | .freeBytes bytes =>
      let nextUsed := if bytes <= s.usedBytes then s.usedBytes - bytes else 0
      { state := { s with usedBytes := nextUsed, reclaimRetries := 0 }
      , outcome := .okFreed }
  | .accessPayload addr len =>
      if addr >= s.payloadStart && len <= s.hardLimit && addr - s.payloadStart <= s.hardLimit - len then
        { state := s, outcome := .okPayloadAccess }
      else
        { state := s, outcome := .errGuardPageViolation }
  | .requestInterrupt lvl =>
      let nextLvl := InterruptLevel.strongest s.interruptLevel lvl
      let nextTerm := s.terminating || (lvl == .terminateOnly)
      { state := { s with
          activeLimit := kInterruptLimit
          interruptPending := true
          interruptLevel := nextLvl
          terminating := nextTerm }
      , outcome := .okInterruptArmed }
  | .clearInterrupt =>
      if s.terminating then
        { state := s, outcome := .errTerminationActive }
      else
        { state := { s with
            activeLimit := s.realLimit
            interruptPending := false
            interruptLevel := .anyEffect }
        , outcome := .okInterruptCleared }
  | .enterCall =>
      if (s.reentryMask &&& 0x01) != 0 then
        { state := s, outcome := .errReentryForbidden }
      else
        { state := { s with callDepth := s.callDepth + 1 }
        , outcome := .okCallEntered }
  | .exitCall =>
      if s.callDepth == 0 then
        { state := s, outcome := .errNoActiveCall }
      else
        { state := { s with callDepth := s.callDepth - 1 }
        , outcome := .okCallExited }
  | .pushTryFrame =>
      { state := { s with tryDepth := s.tryDepth + 1 }
      , outcome := .okTryPushed }
  | .popTryFrame _trySwallow =>
      if s.tryDepth == 0 then
        { state := s, outcome := .errNoTryFrame }
      else if s.terminating && s.callDepth > 0 then
        -- Non-swallowable termination propagation while nested frames remain on stack.
        { state := { s with tryDepth := s.tryDepth - 1 }
        , outcome := .okPropagateTermination }
      else
        { state := { s with tryDepth := s.tryDepth - 1 }
        , outcome := .okTryPopped }
  | .resetTermination =>
      if s.callDepth > 0 then
        { state := s, outcome := .errCallStackNotUnwound }
      else
        { state := { s with
            terminating := false
            interruptPending := false
            activeLimit := s.realLimit
            interruptLevel := .anyEffect }
        , outcome := .okTerminationReset }
  | .setReentryBits bits =>
      { state := { s with reentryMask := bits &&& 0x07 }
      , outcome := .okReentryMaskUpdated }
  | .acquireLease wantMut =>
      match s.bufState with
      | .detached => { state := s, outcome := .errBufDetached }
      | .outOfBounds => { state := s, outcome := .errBufOob }
      | .shared =>
          if wantMut then
            { state := s, outcome := .errSharedNoMutSlice }
          else if s.bufByteLen == 0 then
            { state := s, outcome := .okZeroLenImmediate }
          else
            { state := { s with activeLeases := s.activeLeases + 1 }
            , outcome := .okLeaseAcquired }
      | .immutable =>
          if wantMut then
            { state := s, outcome := .errImmutableNoMut }
          else if s.bufByteLen == 0 then
            { state := s, outcome := .okZeroLenImmediate }
          else
            { state := { s with activeLeases := s.activeLeases + 1 }
            , outcome := .okLeaseAcquired }
      | .attached =>
          if s.bufByteLen == 0 then
            { state := s, outcome := .okZeroLenImmediate }
          else
            { state := { s with bufState := .pinned, activeLeases := s.activeLeases + 1 }
            , outcome := .okLeaseAcquired }
      | .pinned =>
          if s.bufByteLen == 0 then
            { state := s, outcome := .okZeroLenImmediate }
          else
            { state := { s with activeLeases := s.activeLeases + 1 }
            , outcome := .okLeaseAcquired }
  | .releaseLease =>
      if s.activeLeases == 0 then
        { state := s, outcome := .errNoActiveLease }
      else
        let rem := s.activeLeases - 1
        let nextBuf := if rem == 0 && s.bufState == .pinned then .attached else s.bufState
        { state := { s with bufState := nextBuf, activeLeases := rem }
        , outcome := .okLeaseReleased }
  | .detachBuffer =>
      if s.activeLeases > 0 then
        { state := s, outcome := .errLeasesActive }
      else
        match s.bufState with
        | .shared | .immutable => { state := s, outcome := .errCannotDetach }
        | _ =>
            { state := { s with
                bufState := .detached
                bufByteLen := 0
                detachEpoch := s.detachEpoch + 1 }
            , outcome := .okDetached }
  | .resizeBuffer newLen =>
      if s.activeLeases > 0 then
        { state := s, outcome := .errLeasesActive }
      else
        match s.bufState with
        | .detached | .immutable => { state := s, outcome := .errCannotResize }
        | _ =>
            let capPages := if s.bufMaxPages <= WASM_MAX_PAGES then s.bufMaxPages else WASM_MAX_PAGES
            let maxBytes := capPages * WASM_PAGE_BYTES
            if newLen > maxBytes then
              { state := s, outcome := .errResizeExceedsMax }
            else
              let nextBuf :=
                if newLen < s.bufByteLen && newLen == 0 && s.bufState != .shared then .outOfBounds
                else s.bufState
              { state := { s with
                  bufState := nextBuf
                  bufByteLen := newLen
                  detachEpoch := s.detachEpoch + 1 }
              , outcome := .okResized }
  | .wasmGrow deltaPages =>
      if (s.reentryMask &&& 0x04) != 0 then
        { state := s, outcome := .errReentryForbidden }
      else if s.activeLeases > 0 then
        { state := s, outcome := .errLeasesActive }
      else
        match s.bufState with
        | .detached | .immutable => { state := s, outcome := .errCannotResize }
        | _ =>
            let capPages := if s.bufMaxPages <= WASM_MAX_PAGES then s.bufMaxPages else WASM_MAX_PAGES
            let curPages := s.bufByteLen / WASM_PAGE_BYTES
            if curPages <= capPages && deltaPages <= capPages - curPages then
              let newPages := curPages + deltaPages
              let newBytes := newPages * WASM_PAGE_BYTES
              { state := { s with
                  bufByteLen := newBytes
                  detachEpoch := s.detachEpoch + 1 }
              , outcome := .okWasmGrown }
            else
              { state := s, outcome := .errWasmPageLimit }

/-! ### Formal Safety Contract (`SandboxLeaseSpec`) -/

/-- `SandboxWF` (quota, bounded retries, stack guard sentinel, 3-bit mask, 4 GiB cap, guard pages) is preserved across every step. -/
def SandboxWfPreservedSpec : Prop :=
  ∀ (s : SandboxState) (op : SandboxOp), SandboxWF s → SandboxWF (step s op).state

/-- On `errQuotaExceeded`, `usedBytes` is atomically rolled back (unchanged). -/
def QuotaRollbackSpec : Prop :=
  ∀ (s : SandboxState) (bytes reclaimable : UInt64),
    (step s (.allocBytes bytes reclaimable)).outcome = .errQuotaExceeded →
    (step s (.allocBytes bytes reclaimable)).state.usedBytes = s.usedBytes

/-- Metadata/guard-page disjointness: any access below `payloadStart` (into metadata/guard cage) is rejected. -/
def GuardPageDisjointSpec : Prop :=
  ∀ (s : SandboxState) (addr len : UInt64),
    SandboxWF s → addr.toNat < s.guardEnd.toNat →
    (step s (.accessPayload addr len)).outcome = .errGuardPageViolation

/-- Active external leases block `detachBuffer`, `resizeBuffer`, and `wasmGrow`. -/
def LeasesGuardMutationsSpec : Prop :=
  ∀ (s : SandboxState) (newLen deltaPages : UInt64),
    s.activeLeases > 0 →
    (step s .detachBuffer).outcome = .errLeasesActive ∧
    (step s (.resizeBuffer newLen)).outcome = .errLeasesActive ∧
    ((s.reentryMask &&& 0x04) = 0 → (step s (.wasmGrow deltaPages)).outcome = .errLeasesActive)

/-- `.shared` buffers unconditionally forbid mutable slice borrows (`acquireLease true`). -/
def SharedForbidsMutBorrowSpec : Prop :=
  ∀ s : SandboxState,
    s.bufState = .shared →
    (step s (.acquireLease true)).outcome = .errSharedNoMutSlice

/-- Zero-length buffers dispose immediately without incrementing `activeLeases`. -/
def ZeroLenImmediateDisposalSpec : Prop :=
  ∀ (s : SandboxState) (wantMut : Bool),
    s.bufByteLen = 0 →
    (step s (.acquireLease wantMut)).state.activeLeases = s.activeLeases

/-- Termination flag is never cleared by `popTryFrame`, `clearInterrupt`, or `resetTermination` while `callDepth > 0`. -/
def TerminationNonSwallowableSpec : Prop :=
  ∀ (s : SandboxState) (trySwallow : Bool),
    s.terminating = true → s.callDepth > 0 →
    (step s (.popTryFrame trySwallow)).state.terminating = true ∧
    (step s .clearInterrupt).state.terminating = true ∧
    (step s .resetTermination).state.terminating = true

/-- `wasmGrow` never overflows the 4 GiB (`65536 * 65536`) linear memory cap. -/
def WasmGrowNoOverflowSpec : Prop :=
  ∀ (s : SandboxState) (deltaPages : UInt64),
    SandboxWF s →
    (step s (.wasmGrow deltaPages)).state.bufByteLen.toNat ≤
      WASM_MAX_PAGES.toNat * WASM_PAGE_BYTES.toNat

/-- `InterruptLevel` forms a valid total order lattice `terminateOnly <= noHeapWrites <= anyEffect`. -/
def InterruptLatticeSpec : Prop :=
  (∀ l : InterruptLevel, InterruptLevel.le l l) ∧
  (∀ a b c : InterruptLevel, InterruptLevel.le a b → InterruptLevel.le b c → InterruptLevel.le a c) ∧
  (∀ a b : InterruptLevel, InterruptLevel.le a b → InterruptLevel.le b a → a = b) ∧
  InterruptLevel.le .terminateOnly .noHeapWrites ∧
  InterruptLevel.le .noHeapWrites .anyEffect

/-- Master contract for `SandboxLeaseModel`. -/
def SandboxLeaseSpec : Prop :=
  SandboxWfPreservedSpec ∧
  QuotaRollbackSpec ∧
  GuardPageDisjointSpec ∧
  LeasesGuardMutationsSpec ∧
  SharedForbidsMutBorrowSpec ∧
  ZeroLenImmediateDisposalSpec ∧
  TerminationNonSwallowableSpec ∧
  WasmGrowNoOverflowSpec ∧
  InterruptLatticeSpec

end Specs.Models.SandboxLeaseModel
