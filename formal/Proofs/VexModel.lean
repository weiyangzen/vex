import Specs.Models.PoolU32Model
import Specs.Models.PerceusI32Model
import Specs.Models.IoReactorModel
import Specs.Models.SandboxLeaseModel
import Specs.Models.VexCoreSemModel
import VexModel.PoolU32Proof
import VexModel.PerceusI32Proof
import VexModel.IoReactorProof
import VexModel.SandboxLeaseProof
import VexModel.VexCoreSemProof

/-!
# VEX Executable Finite-Width State-Machine Soundness Certification (`plt#PLT-008`)

Top-level certification target `VexModel.model_soundness` audited by:
`verify_lean.py oracle lean:VexModel.model_soundness --project formal --spec-dir Specs`.

Conjoins all five finite-width safety contracts covering gaps G01–G13:
1. `Specs.Models.PoolU32Model.PoolU32Spec` — 4-state `UInt32` generational table,
   `RETIRED_GEN = 0xFFFFFFFF` wraparound immunity, host `zap`, runtime `TagRange`.
2. `Specs.Models.PerceusI32Model.PerceusI32Spec` — signed `Int32` Perceus FBIP RC,
   unique-only `dropReuse`/`writeUnique`, immortal `INT32_MIN` sticky, irreversible atomic promotion.
3. `Specs.Models.IoReactorModel.IoReactorSpec` — `Static` zero-heap-alloc, bounded `OpPool`,
   quarantined `Poisoned` slabs, non-reentrant submit, fair per-address `FutexQueue`.
4. `Specs.Models.SandboxLeaseModel.SandboxLeaseSpec` — guard-page disjointness,
   `usedBytes <= hardLimit` quota & rollback, lock-free `VexStackGuard`, non-swallowable
   termination propagation, `ExternalBufferLease` refcount guards, 4 GiB Wasm grow cap.
5. `Specs.Models.VexCoreSemModel.VexCoreSemSpec` — 12-width no-wrap `TypedArray`,
   `ToUint8Clamp`, total `DoubleToInt32`, safe `checkedDivI64`, masked shifts, `-0.0`/NaN,
   bounded-depth RFC 8259 JSON security parser, non-zero seeded hash, AoS == SoA equivalence.
-/

namespace VexModel

/-- Master formal soundness theorem across all 5 finite-width executable VEX state machines. -/
theorem model_soundness :
    Specs.Models.PoolU32Model.PoolU32Spec ∧
    Specs.Models.PerceusI32Model.PerceusI32Spec ∧
    Specs.Models.IoReactorModel.IoReactorSpec ∧
    Specs.Models.SandboxLeaseModel.SandboxLeaseSpec ∧
    Specs.Models.VexCoreSemModel.VexCoreSemSpec :=
  ⟨pool_u32_soundness,
   perceus_i32_soundness,
   io_reactor_soundness,
   sandbox_lease_soundness,
   vex_core_sem_soundness⟩

end VexModel
