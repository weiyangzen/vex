# Canon Excerpt: `C-MLIR` — LLVM/MLIR (`Linalg`, `Vector`, `GPU` & Textual Pipeline)

- **Canon ID**: `C-MLIR`
- **Locator**: `https://github.com/llvm/llvm-project`
- **Pinned Commit SHA**: `a09cfc29636b380b845db138f0c9164d84560df2` (commit date `2026-12-07T16:55:47Z`)
- **Retrieved**: `2026-12-08`
- **Mode**: `extracted`
- **Level**: `V` (primary source code and official MLIR design rationale verified at pinned commit)
- **License**: `Apache-2.0-WITH-LLVM-exception`
- **Governed Items**: `M-001`, `PLT-006`, `PLT-007`, `GPU-001`, `GPU-002`, `GPU-003` (also cited by `M-002`, `M-003`)
- **Companion Deep Learn Note**: `Docs/learn/files/mlir/linalg_vector_gpu_learn.md`

## Extracted Primary-Source Facts

1. **Structured `Linalg` Preserves Semantics & Uses Monotonic Progressive Lowering**: `Linalg` encodes iteration spaces and memory access geometry declaratively via `AffineMap`s and `iterator_types`, explicitly rejecting early lowering to scalar loops/CFG or fragile polyhedral raising (`mlir/docs/Rationale/RationaleLinalgDialect.md:449-508`). Unlike closed polyhedral IRs, `Linalg` is intentionally non-closed: tiling/fusion monotonically lower into `scf` + `vector` (`mlir/docs/Rationale/RationaleLinalgDialect.md:648-675`).
2. **Fusion, Tiling, Destination-Passing Bufferization & Vectorization**:
   - Elementwise fusion composes the inverse of the producer's invertible result `AffineMap` with the consumer map (`mlir/lib/Dialect/Linalg/Transforms/ElementwiseOpFusion.cpp:49-76`).
   - Tiling computes ranges via `makeComposedFoldedMultiResultAffineApply`, drops zero tile dimensions, and emits positive-index compile-time/runtime assertions (`mlir/lib/Dialect/Linalg/Transforms/Tiling.cpp:43-90`).
   - One-shot bufferization relies on `DestinationStyleOpInterface` (`ins`/`outs`) to replace tensor ops with zero-return in-place `memref` ops (`mlir/lib/Dialect/Linalg/Transforms/BufferizableOpInterfaceImpl.cpp:25-92`).
   - Vectorization emits `vector.transfer_read`/`vector.transfer_write` pairs and bails out on dynamic unhinted dimensions or non-unit strides (`mlir/lib/Dialect/Linalg/Transforms/Vectorization.cpp:62-84`).
3. **Virtual vs. Hardware Vector Layering & LLVM Constraints**:
   - `vector` separates machine-agnostic `n-D` Virtual Vectors from Hardware Vector dialects (`X86`, `ArmNeon`, `ArmSVE`, `NVVM`) and 1-D LLVM vectors (`mlir/docs/Dialects/Vector.md:35-118`).
   - `n-D` vectors lower to nested LLVM aggregates of 1-D vectors (`!llvm."[s_0 x ... <s_{n-1} x T>]"`), so outer dimensions only permit static `extractvalue`/`insertvalue` indexing and scalable dimensions (`[N]`) are legal only on the trailing 1-D dimension (`mlir/docs/Dialects/Vector.md:77-105`, `283-375`).
   - `ConvertVectorToLLVMPass` runs two phases: greedy `vector -> vector` lowering (requiring `VectorToSCF` first for transfer `rank > 1`, line 86-87) followed by partial conversion to `LLVM` + opt-in `x86` / `arm_neon` / `arm_sve` dialects (`mlir/lib/Conversion/VectorToLLVM/ConvertVectorToLLVMPass.cpp:44-145`).
4. **GPU Kernel Outlining, Target Attributes, NVVM & SPIR-V Pipelines**:
   - Workgroup/private buffers are scoped to `gpu.func` attributions rather than module globals or `alloca` (`mlir/docs/Dialects/GPU.md:51-67`).
   - `GpuKernelOutliningPass` outlines `gpu.launch` into `gpu.module`/`gpu.func`, injects block/thread/grid/block-dim ops, and sinks pure index ops (`Constant`, `memref.dim`, `arith.select`, `arith.cmpi`) (`mlir/lib/Dialect/GPU/Transforms/KernelOutlining.cpp:46-100`).
   - `gpu-lower-to-nvvm-pipeline` lowers explicitly parallel IR in three strict stages: common lowering + `nvvm-attach-target` -> nested `gpu.module` `convert-gpu-to-nvvm` + `reconcile-unrealized-casts` -> host `gpu-to-llvm` + `gpu-module-to-binary` (`isa`/`bin`/`fatbin`) (`mlir/lib/Dialect/GPU/Pipelines/GPUToNVVMPipeline.cpp:42-128`, `mlir/lib/Dialect/GPU/Transforms/ModuleToBinary.cpp:38-95`).
   - `SPIRVAttachTarget` attaches `#spirv.target_env` (`mlir/lib/Dialect/GPU/Transforms/SPIRV/SPIRVAttachTarget.cpp:45-75`), and `GPUToSPIRVPass` clones `gpu.module` into a sibling `spirv.module` while branching placement on `spirv::Capability::Kernel` vs. Vulkan Shader (`mlir/lib/Conversion/GPUToSPIRV/GPUToSPIRVPass.cpp:36-101`).
5. **Two-Stage Textual Conversion & Translation**: Dialect conversions use `TypeConverter` + `unrealized_conversion_cast` + `-reconcile-unrealized-casts` inside `mlir-opt`, followed by one-to-one export via `mlir-translate --mlir-to-llvmir` (`mlir/docs/TargetLLVMIR.md:3-50`, `mlir/tools/mlir-opt/mlir-opt.cpp:17-24`, `mlir/tools/mlir-translate/mlir-translate.cpp:40-45`).

## How to Apply

### Applicable Conditions & Concrete Rules for VURO

- **`PLT-006` (`VuroHIR` Semantic Optimizer)**:
  - **Rule 1 (Preserve Structured Ops & Destination-Passing Style)**: Lower VURO `Table<T>` SoA traversals, deforestation pipelines, and `effect(pure)` reductions to structured `linalg.generic` / named `linalg` ops with explicit `ins`/`outs` destination operands; never lower compute kernels to scalar `scf.for`/`cf` before `Linalg` fusion and tiling.
  - **Rule 2 (Invertible Maps for Fusion)**: Emit canonical invertible `AffineMap`s on producer outputs so `LinalgElementwiseOpFusion` eliminates intermediate buffers without heap allocation.
- **`PLT-007` (Decoupled Typed Textual MLIR Emitter & Driver)**:
  - **Rule 3 (Strict Subprocess Separation)**: Emit verified textual `.mlir` from Rust and invoke pinned `mlir-opt` (dialect conversion + `-reconcile-unrealized-casts`) followed by `mlir-translate --mlir-to-llvmir` and `opt`/`llc`/`lld` (Dev `-O0` fast path; Release `-O3`/ThinLTO/PGO). Never introduce in-process MLIR C++/C-API link dependencies into the Rust frontend.
  - **Rule 4 (Uniform TypeConverter & Cast Cleanup)**: Every pass pipeline ending in LLVM dialect must conclude with `-reconcile-unrealized-casts` before `mlir-translate`, failing fast if any `unrealized_conversion_cast` remains.
- **`GPU-001` & `GPU-002` (Multi-Core & AVX-512/NEON/SVE Tiling)**:
  - **Rule 5 (Monotonic Pass Ordering)**: Run passes in strict monotonic order: `linalg` elementwise fusion -> `linalg` multi-level cache/register tiling (`scf.forall`/`scf.for`) -> `linalg` vectorization (`vector.transfer_*`) -> one-shot bufferization -> `convert-vector-to-scf` (eliminating transfer `rank > 1`) -> `convert-vector-to-llvm` with explicit target ISA flags (`enable-x86` for 9950X3D2 AVX-512, `enable-arm-neon`/`enable-arm-sve` for ARM64).
  - **Rule 6 (Vector Shape Discipline)**: Keep outer register-tile dimensions static and restrict scalable dimensions (`[N]`) exclusively to the trailing 1-D vector dimension so LLVM IR lowering never fails or spills to memory.
- **`GPU-003` (Unified GPU Offload: CUDA NVVM/PTX + SPIR-V -> Naga)**:
  - **Rule 7 (Explicit Parallelism Before GPU Pipelines)**: Map `effect(pure)` parallel loops (`scf.parallel`/`scf.forall`) to GPU grid/block/thread dimensions (`ParallelLoopMapper` / `scf-to-gpu`) *before* invoking `gpu-kernel-outlining` or `gpu-lower-to-nvvm-pipeline` (the NVVM pipeline performs zero auto-parallelization).
  - **Rule 8 (Dual-Target Serialization)**: Emit target-neutral `gpu.module`/`gpu.func` with function-scoped workgroup attributions; attach `#nvvm.target{chip="sm_86", O=3}` (RTX 3090 Ampere) + `gpu-module-to-binary` (`isa`/`fatbin`) for CUDA, and attach `#spirv.target_env` (Vulkan Shader capabilities) + `convert-gpu-to-spirv` -> `spirv` binary -> Naga for Metal MSL / DX12 / Vulkan.

### Common Misreadings & Pitfalls

- **Misreading 1**: Assuming `gpu-lower-to-nvvm-pipeline` parallelizes sequential or `linalg` loops automatically. **Correction**: `mlir/docs/Dialects/GPU.md:108-110` explicitly states it requires explicitly parallel IR upfront.
- **Misreading 2**: Invoking `--convert-vector-to-llvm` directly on 2-D/3-D `vector.transfer_read`/`transfer_write`. **Correction**: `ConvertVectorToLLVMPass.cpp:86-87` caps transfer lowering at `maxTransferRank=1`; `--convert-vector-to-scf` must run first.
- **Misreading 3**: Assuming `convert-gpu-to-spirv` replaces `gpu.module` in place. **Correction**: `GPUToSPIRVPass.cpp:36-44, 95-101` clones into a sibling `spirv.module` because host `gpu.launch_func` still references the original `gpu.module` symbol.

### How to Verify Compliance

1. Every textual MLIR lowering stage in `PLT-007`, `GPU-002`, and `GPU-003` passes `mlir-opt --verify-each` and `FileCheck` golden IR assertions verifying zero remaining `linalg.*`, `vector.transfer_*`, or `unrealized_conversion_cast` ops prior to `mlir-translate`.
2. CPU AVX-512 micro-kernels (`GPU-002` / `W4`, `W5`) verify emitted `zmm` / vector FMA instructions via `llvm-mca` / `objdump` on `sansha-249`.
3. GPU kernels (`GPU-003` / `W7`) verify valid PTX (`sm_86` on RTX 3090) and valid SPIR-V (`spirv-val` + Naga MSL/WGSL/HLSL translation) from the same outlined `gpu.module`.

## Why Authoritative

- **Primary Upstream Source of VURO's Backend Spine**: VURO's frozen `DECIDE compiler_spine=rust_hir_plus_decoupled_textual_mlir` (`docs/00_Master_Blueprint.md:18`) directly relies on upstream `mlir-opt` and `mlir-translate` pass semantics. Pinning `llvm/llvm-project` at `a09cfc29636b380b845db138f0c9164d84560df2` locks the exact pass names, type-conversion contracts, and target attribute schemas rather than relying on stale blog posts or outdated MLIR tutorials.
- **Co-Design Alignment with VURO Invariants**: MLIR's `Linalg` destination-passing style (`BufferizableOpInterfaceImpl.cpp:25-92`) matches VURO's zero-GC Mutable Value Semantics + columnar `Table<T>` slabs (`PLT-004`/`PLT-006`); MLIR's `Vector` virtual-to-hardware layering (`Vector.md:35-118`, `ConvertVectorToLLVMPass.cpp:44-145`) saturates 9950X3D2 AVX-512 and ARM64 NEON/SVE (`W4`/`W5`); and MLIR's `GPU` outlining + target-attribute binary serialization (`GPUToNVVMPipeline.cpp`, `GPUToSPIRVPass.cpp`, `ModuleToBinary.cpp`) unifies RTX 3090 CUDA and cross-OS SPIR-V/Naga offload (`W7`) without duplicating frontend lowering.
- **Alternatives Rejected**: Bypassing MLIR to emit raw LLVM IR directly from Rust (loses structured `Linalg` fusion/tiling and multi-target GPU outlining) or embedding MLIR via C++/C-API `melior` bindings (violates `W8` `< 1.5s` Dev compile speed and degrades textual `FileCheck` auditability).
