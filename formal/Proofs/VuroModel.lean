import Specs.Models.PoolU32Model
import Specs.Models.PerceusI32Model
import Specs.Models.IoReactorModel
import Specs.Models.SandboxLeaseModel
import Specs.Models.VuroCoreSemModel
import VuroModel.PoolU32Proof
import VuroModel.PerceusI32Proof
import VuroModel.IoReactorProof
import VuroModel.SandboxLeaseProof
import VuroModel.VuroCoreSemProof

/-!
# VURO Executable Finite-Width State-Machine Soundness Certification (`plt#PLT-008`)

Top-level certification target `VuroModel.model_soundness` audited by:
`verify_lean.py oracle lean:VuroModel.model_soundness --project formal --spec-dir Specs`.

Conjoins all five finite-width safety contracts covering gaps G01–G13:
1. `Specs.Models.PoolU32Model.PoolU32Spec` — 4-state `UInt32` generational table,
   `RETIRED_GEN = 0xFFFFFFFF` wraparound immunity, host `zap`, runtime `TagRange`.
2. `Specs.Models.PerceusI32Model.PerceusI32Spec` — signed `Int32` Perceus FBIP RC,
   unique-only `dropReuse`/`writeUnique`, immortal `INT32_MIN` sticky, irreversible atomic promotion.
3. `Specs.Models.IoReactorModel.IoReactorSpec` — `Static` zero-heap-alloc, bounded `OpPool`,
   quarantined `Poisoned` slabs, non-reentrant submit, fair per-address `FutexQueue`.
4. `Specs.Models.SandboxLeaseModel.SandboxLeaseSpec` — guard-page disjointness,
   `usedBytes <= hardLimit` quota & rollback, lock-free `VuroStackGuard`, non-swallowable
   termination propagation, `ExternalBufferLease` refcount guards, 4 GiB Wasm grow cap.
5. `Specs.Models.VuroCoreSemModel.VuroCoreSemSpec` — 12-width no-wrap `TypedArray`,
   `ToUint8Clamp`, total `DoubleToInt32`, safe `checkedDivI64`, masked shifts, `-0.0`/NaN,
   bounded-depth RFC 8259 JSON security parser, non-zero seeded hash, AoS == SoA equivalence.
-/

namespace VuroModel

/-- Master formal soundness theorem across all 5 finite-width executable VURO state machines. -/
theorem model_soundness :
    Specs.Models.PoolU32Model.PoolU32Spec ∧
    Specs.Models.PerceusI32Model.PerceusI32Spec ∧
    Specs.Models.IoReactorModel.IoReactorSpec ∧
    Specs.Models.SandboxLeaseModel.SandboxLeaseSpec ∧
    Specs.Models.VuroCoreSemModel.VuroCoreSemSpec :=
  ⟨pool_u32_soundness,
   perceus_i32_soundness,
   io_reactor_soundness,
   sandbox_lease_soundness,
   vuro_core_sem_soundness⟩

end VuroModel
