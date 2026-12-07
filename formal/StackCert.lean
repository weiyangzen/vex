import B3ELean.Core
import B3ELean.Soundness

open B3ELean

def certIR : StackIR :=
{
  budgetCap := 5000,
  pathPolicy := .dagOrdered,
  nodes := [
    { id := ⟨"cio", "CIO-001"⟩, role := .leaf, mark := .accepted, layerRank := 3, budgetLoc := 4000, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "cpu_io", "io_runtime"], ["verify", "gates", "CIO-001.sh"]], capabilities := ["cio_async_dst"] },
    { id := ⟨"cio", "CIO-002"⟩, role := .leaf, mark := .accepted, layerRank := 4, budgetLoc := 3500, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "cpu_io", "codecs"], ["verify", "gates", "CIO-002.sh"]], capabilities := ["cio_simd_codecs"] },
    { id := ⟨"cio", "CIO-003"⟩, role := .leaf, mark := .accepted, layerRank := 4, budgetLoc := 2500, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "cpu_io", "edge_pack"], ["verify", "gates", "CIO-003.sh"]], capabilities := ["cio_edge_density"] },
    { id := ⟨"cio", "CIO-004"⟩, role := .leaf, mark := .accepted, layerRank := 4, budgetLoc := 3000, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "cpu_io", "ffi_wasm"], ["verify", "gates", "CIO-004.sh"]], capabilities := ["cio_ffi_wasm"] },
    { id := ⟨"gpu", "GPU-001"⟩, role := .leaf, mark := .accepted, layerRank := 3, budgetLoc := 3500, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "parallel_gpu", "multicore"], ["verify", "gates", "GPU-001.sh"]], capabilities := ["gpu_multicore_sched"] },
    { id := ⟨"gpu", "GPU-002"⟩, role := .leaf, mark := .accepted, layerRank := 3, budgetLoc := 3000, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "parallel_gpu", "simd_tiling"], ["verify", "gates", "GPU-002.sh"]], capabilities := ["gpu_simd_tiling"] },
    { id := ⟨"gpu", "GPU-003"⟩, role := .leaf, mark := .accepted, layerRank := 4, budgetLoc := 4500, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "parallel_gpu", "gpu_offload"], ["verify", "gates", "GPU-003.sh"]], capabilities := ["gpu_heterogeneous_offload"] },
    { id := ⟨"mig", "MIG-001"⟩, role := .leaf, mark := .accepted, layerRank := 3, budgetLoc := 3500, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "migrate", "ts_to_vex"], ["verify", "gates", "MIG-001.sh"]], capabilities := ["mig_ts_transform"] },
    { id := ⟨"mig", "MIG-002"⟩, role := .leaf, mark := .accepted, layerRank := 4, budgetLoc := 2500, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "migrate", "diff_fuzz"], ["verify", "gates", "MIG-002.sh"]], capabilities := ["mig_diff_fuzzer"] },
    { id := ⟨"mig", "MIG-003"⟩, role := .leaf, mark := .accepted, layerRank := 4, budgetLoc := 2500, hasOracle := true, isHarvest := false, ownedPaths := [["targets", "migrate", "cross_dist"], ["verify", "gates", "MIG-003.sh"]], capabilities := ["mig_cross_os_dist"] },
    { id := ⟨"plt", "PLT-001"⟩, role := .platform, mark := .accepted, layerRank := 0, budgetLoc := 3500, hasOracle := true, isHarvest := false, ownedPaths := [["verify", "oracle"], ["benchmarks"], ["verify", "gates", "PLT-001.sh"]], capabilities := ["oracle_harness"] },
    { id := ⟨"plt", "PLT-002"⟩, role := .platform, mark := .accepted, layerRank := 0, budgetLoc := 3000, hasOracle := true, isHarvest := false, ownedPaths := [["platform", "spec"], ["formal", "Specs"], ["formal", "Proofs"], ["verify", "gates", "PLT-002.sh"]], capabilities := ["formal_soundness"] },
    { id := ⟨"plt", "PLT-003"⟩, role := .platform, mark := .accepted, layerRank := 1, budgetLoc := 3000, hasOracle := true, isHarvest := false, ownedPaths := [["platform", "pal"], ["verify", "gates", "PLT-003.sh"]], capabilities := ["cross_os_pal"] },
    { id := ⟨"plt", "PLT-004"⟩, role := .platform, mark := .accepted, layerRank := 1, budgetLoc := 4500, hasOracle := true, isHarvest := false, ownedPaths := [["platform", "runtime_mem"], ["verify", "gates", "PLT-004.sh"]], capabilities := ["zero_gc_soa_memory"] },
    { id := ⟨"plt", "PLT-005"⟩, role := .platform, mark := .accepted, layerRank := 2, budgetLoc := 5000, hasOracle := true, isHarvest := false, ownedPaths := [["platform", "frontend"], ["verify", "gates", "PLT-005.sh"]], capabilities := ["parallel_frontend"] },
    { id := ⟨"plt", "PLT-006"⟩, role := .platform, mark := .accepted, layerRank := 2, budgetLoc := 5000, hasOracle := true, isHarvest := false, ownedPaths := [["platform", "hir"], ["verify", "gates", "PLT-006.sh"]], capabilities := ["hir_semantic_optimizer"] },
    { id := ⟨"plt", "PLT-007"⟩, role := .platform, mark := .accepted, layerRank := 3, budgetLoc := 4500, hasOracle := true, isHarvest := false, ownedPaths := [["platform", "mlir_backend"], ["verify", "gates", "PLT-007.sh"]], capabilities := ["decoupled_mlir_backend"] },
    { id := ⟨"top", "M-001"⟩, role := .master, mark := .accepted, layerRank := 0, budgetLoc := 3000, hasOracle := true, isHarvest := false, ownedPaths := [["docs", "learn"], ["canon", "manifest.tsv"], ["canon", "excerpts"], ["instruments.tsv"], ["verify", "gates", "M-001.sh"]], capabilities := [] },
    { id := ⟨"top", "M-002"⟩, role := .master, mark := .accepted, layerRank := 4, budgetLoc := 1000, hasOracle := true, isHarvest := false, ownedPaths := [["verify", "waves", "wave1_receipt.json"], ["verify", "gates", "M-002.sh"]], capabilities := [] },
    { id := ⟨"top", "M-003"⟩, role := .master, mark := .accepted, layerRank := 4, budgetLoc := 1500, hasOracle := true, isHarvest := false, ownedPaths := [["verify", "waves", "wave2_receipt.json"], ["formal", "StackCert.lean"], ["verify", "gates", "M-003.sh"]], capabilities := [] }
  ],
  edges := [
    { src := ⟨"cio", "CIO-001"⟩, dst := ⟨"cio", "CIO-002"⟩, kind := .local_ },
    { src := ⟨"cio", "CIO-001"⟩, dst := ⟨"cio", "CIO-004"⟩, kind := .local_ },
    { src := ⟨"cio", "CIO-003"⟩, dst := ⟨"top", "M-002"⟩, kind := .cross },
    { src := ⟨"cio", "CIO-004"⟩, dst := ⟨"top", "M-003"⟩, kind := .cross },
    { src := ⟨"gpu", "GPU-001"⟩, dst := ⟨"gpu", "GPU-003"⟩, kind := .local_ },
    { src := ⟨"gpu", "GPU-002"⟩, dst := ⟨"gpu", "GPU-003"⟩, kind := .local_ },
    { src := ⟨"gpu", "GPU-003"⟩, dst := ⟨"top", "M-003"⟩, kind := .cross },
    { src := ⟨"mig", "MIG-001"⟩, dst := ⟨"mig", "MIG-002"⟩, kind := .local_ },
    { src := ⟨"mig", "MIG-003"⟩, dst := ⟨"top", "M-003"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-001"⟩, dst := ⟨"cio", "CIO-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-001"⟩, dst := ⟨"gpu", "GPU-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-001"⟩, dst := ⟨"mig", "MIG-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-001"⟩, dst := ⟨"plt", "PLT-003"⟩, kind := .local_ },
    { src := ⟨"plt", "PLT-002"⟩, dst := ⟨"plt", "PLT-004"⟩, kind := .local_ },
    { src := ⟨"plt", "PLT-002"⟩, dst := ⟨"plt", "PLT-005"⟩, kind := .local_ },
    { src := ⟨"plt", "PLT-003"⟩, dst := ⟨"cio", "CIO-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-003"⟩, dst := ⟨"mig", "MIG-003"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-003"⟩, dst := ⟨"plt", "PLT-004"⟩, kind := .local_ },
    { src := ⟨"plt", "PLT-004"⟩, dst := ⟨"cio", "CIO-002"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-004"⟩, dst := ⟨"cio", "CIO-003"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-004"⟩, dst := ⟨"plt", "PLT-006"⟩, kind := .local_ },
    { src := ⟨"plt", "PLT-005"⟩, dst := ⟨"mig", "MIG-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-005"⟩, dst := ⟨"plt", "PLT-006"⟩, kind := .local_ },
    { src := ⟨"plt", "PLT-006"⟩, dst := ⟨"plt", "PLT-007"⟩, kind := .local_ },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"cio", "CIO-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"cio", "CIO-003"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"cio", "CIO-004"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"gpu", "GPU-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"gpu", "GPU-002"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"mig", "MIG-001"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"mig", "MIG-003"⟩, kind := .cross },
    { src := ⟨"plt", "PLT-007"⟩, dst := ⟨"top", "M-002"⟩, kind := .cross },
    { src := ⟨"top", "M-001"⟩, dst := ⟨"plt", "PLT-001"⟩, kind := .cross },
    { src := ⟨"top", "M-001"⟩, dst := ⟨"plt", "PLT-002"⟩, kind := .cross },
    { src := ⟨"top", "M-001"⟩, dst := ⟨"top", "M-002"⟩, kind := .local_ },
    { src := ⟨"top", "M-002"⟩, dst := ⟨"top", "M-003"⟩, kind := .local_ }
  ],
  topoWitness := [⟨"top", "M-001"⟩, ⟨"plt", "PLT-001"⟩, ⟨"plt", "PLT-002"⟩, ⟨"plt", "PLT-003"⟩, ⟨"plt", "PLT-005"⟩, ⟨"plt", "PLT-004"⟩, ⟨"plt", "PLT-006"⟩, ⟨"plt", "PLT-007"⟩, ⟨"cio", "CIO-001"⟩, ⟨"cio", "CIO-003"⟩, ⟨"gpu", "GPU-001"⟩, ⟨"gpu", "GPU-002"⟩, ⟨"mig", "MIG-001"⟩, ⟨"mig", "MIG-003"⟩, ⟨"cio", "CIO-002"⟩, ⟨"cio", "CIO-004"⟩, ⟨"top", "M-002"⟩, ⟨"gpu", "GPU-003"⟩, ⟨"mig", "MIG-002"⟩, ⟨"top", "M-003"⟩],
  mandatoryDeps := [⟨"plt", "PLT-001"⟩, ⟨"plt", "PLT-007"⟩],
  promotedCaps := ["cross_os_pal", "decoupled_mlir_backend", "formal_soundness", "hir_semantic_optimizer", "oracle_harness", "parallel_frontend", "zero_gc_soa_memory"]
}

theorem cert_stack_certified : StackCertified certIR :=
  checkStack_sound certIR rfl

#print axioms cert_stack_certified
