import Specs.HirTV.DeforestationSpec
import Specs.HirTV.AutoSoaSpec
import Specs.HirTV.Perceus30BitSpec
import VuroHirTV.DeforestationProof
import VuroHirTV.AutoSoaProof
import VuroHirTV.Perceus30BitProof

/-!
# VURO HIR Translation Validation Soundness Certification (`plt#PLT-013`)

Top-level certification target `VuroHirTV.hir_passes_sound` audited by:
`verify_lean.py oracle lean:VuroHirTV.hir_passes_sound --project formal --spec-dir Specs`.

Conjoins formal soundness proofs across all three `VuroHIR` optimization passes:
1. `Specs.HirTV.DeforestationSpec.DeforestationSpec` — single-pass `.where.update`,
   zero-allocation `.where.map.sum`, adjacent `.where.update` + `.where.map.sum`
   single-loop fusion under predicate invariance, and decidable witness checker soundness.
2. `Specs.HirTV.AutoSoaSpec.AutoSoaSpec` — AoS <-> 64-byte-aligned SoA transposition
   bijection, cell-level column projection equivalence, column-wise update equivalence,
   overflow-free subtraction/shift bounds check, and decidable witness checker soundness.
3. `Specs.HirTV.Perceus30BitSpec.Perceus30BitSpec` — unified 30-bit sticky guard band
   (`RC_STICKY = -1073741824`, `RC_MAX_LOCAL = 1073741823`) Perceus FBIP RC machine,
   unique-only local & final-only atomic reuse tokens, `2^30`-headroom sticky guard band
   absorption, irreversible atomic promotion, FBIP heap-value preservation, and witness
   checker soundness.
-/

namespace VuroHirTV

/-- Master Lean 4 translation-validation soundness theorem across all 3 `VuroHIR` passes. -/
theorem hir_passes_sound :
    Specs.HirTV.DeforestationSpec.DeforestationSpec ∧
    Specs.HirTV.AutoSoaSpec.AutoSoaSpec ∧
    Specs.HirTV.Perceus30BitSpec.Perceus30BitSpec :=
  ⟨deforestation_soundness, auto_soa_soundness, perceus_30bit_soundness⟩

end VuroHirTV
