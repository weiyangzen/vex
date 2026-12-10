# MLIR `Linalg`, `Vector`, `GPU` & Textual Pipeline — Surgical Learn Note (`depth=why`)

- **Canon ID**: `C-MLIR`
- **Upstream Repository**: `https://github.com/llvm/llvm-project`
- **Pinned Commit SHA**: `a09cfc29636b380b845db138f0c9164d84560df2` (`2026-12-07T16:55:47Z`)
- **Retrieved**: `2026-12-08`
- **License**: `Apache-2.0-WITH-LLVM-exception`
- **Governed VURO Items**: `M-001`, `PLT-006`, `PLT-007`, `GPU-001`, `GPU-002`, `GPU-003` (and `M-002`, `M-003`)

## What

MLIR inside `llvm/llvm-project` provides a multi-level intermediate representation and progressive-lowering compiler framework organized into composable dialects (`Linalg`, `Vector`, `SCF`, `MemRef`, `GPU`, `NVVM`, `SPIRV`, `LLVM`) plus standalone textual pipeline drivers (`mlir-opt` and `mlir-translate`).

- **Purpose & Scope for VURO**: Supplies VURO's decoupled backend spine (`DECIDE compiler_spine=rust_hir_plus_decoupled_textual_mlir`), turning canonical `VuroHIR` structured loops, SoA `Table<T>` views, and `effect(pure)` compute regions into fused, tiled, vectorized CPU code (AVX-512 / NEON / SVE) and heterogeneous GPU kernels (CUDA NVVM/PTX for RTX 3090 and SPIR-V for Vulkan/Metal MSL via Naga/DX12).
- **Entry Points**:
  - **Linalg structured ops & transforms**: `mlir/lib/Dialect/Linalg/Transforms/ElementwiseOpFusion.cpp`, `Tiling.cpp`, `Vectorization.cpp`, `BufferizableOpInterfaceImpl.cpp`.
  - **Virtual-to-Hardware Vector lowering**: `mlir/lib/Dialect/Vector/Transforms/LowerVectorContract.cpp` and `mlir/lib/Conversion/VectorToLLVM/ConvertVectorToLLVMPass.cpp`.
  - **GPU outlining, mapping & binary serialization**: `mlir/lib/Dialect/GPU/Transforms/ParallelLoopMapper.cpp`, `KernelOutlining.cpp`, `ModuleToBinary.cpp`, `NVVM/NVVMAttachTarget.cpp`, `SPIRV/SPIRVAttachTarget.cpp`, `mlir/lib/Dialect/GPU/Pipelines/GPUToNVVMPipeline.cpp`, `mlir/lib/Conversion/GPUToNVVM/LowerGpuOpsToNVVMOps.cpp`, and `mlir/lib/Conversion/GPUToSPIRV/GPUToSPIRVPass.cpp`.
  - **Standalone textual pipeline CLI drivers**: `mlir/tools/mlir-opt/mlir-opt.cpp` (registers all dialects, extensions, and passes via `MlirOptMain`) and `mlir/tools/mlir-translate/mlir-translate.cpp` (translates LLVM/SPIR-V MLIR dialects to LLVM IR / target formats via `mlirTranslateMain`).
- **End-to-End Lowering Flow**:
  1. **Tensor / Destination-Passing Structured Compute (`Linalg`)**: High-level elementwise fusion (`ElementwiseOpFusion.cpp`), cache/register tiling (`Tiling.cpp`), and vectorization (`Vectorization.cpp`) operate on declarative indexing maps and iterator types while preserving structured semantics.
  2. **In-Place Bufferization (`BufferizableOpInterfaceImpl.cpp`)**: `DestinationStyleOpInterface` operations lower from pure tensor SSA semantics to in-place `memref` buffers without hidden intermediate allocations.
  3. **Progressive Vector Lowering (`Vector` -> `SCF`/`LLVM`/ISA dialects)**: Multi-dimensional virtual vectors (`vector<MxNxKxf32>`) progressively lower to rank-1 transfers (`VectorToSCF`), contractions (`LowerVectorContract.cpp`), and target-specific `x86` / `arm_neon` / `arm_sve` + `llvm` dialect ops (`ConvertVectorToLLVMPass.cpp`).
  4. **Heterogeneous GPU Offload (`SCF`/`GPU` -> `NVVM` or `SPIRV`)**: Parallel loops map to grid/block/thread dimensions (`ParallelLoopMapper.cpp`), `gpu.launch` regions outline into isolated `gpu.module`/`gpu.func` symbols (`KernelOutlining.cpp`), target attributes attach (`NVVMAttachTarget.cpp` / `SPIRVAttachTarget.cpp`), device modules lower to NVVM (`GPUToNVVMPipeline.cpp`, `LowerGpuOpsToNVVMOps.cpp`) or SPIR-V (`GPUToSPIRVPass.cpp`), and `GpuModuleToBinaryPass` (`ModuleToBinary.cpp`) serializes device code to `isa`/`bin`/`fatbin` before `mlir-translate --mlir-to-llvmir` emits host LLVM IR.
- **Data Structures & Contracts**: Structured indexing via `AffineMap` and `iterator_types`; `DestinationStyleOpInterface` separating `ins(...)` and `outs(...)` operands; `vector` n-D SSA values decoupled from `memref` memory descriptors; `gpu.module` with `TargetAttrInterface` attributes (`#nvvm.target`, `#spirv.target_env`); `unrealized_conversion_cast` bridges reconciled after partial dialect conversions.
- **Dependencies & Side Effects**: Pure `Linalg` tensor ops and `vector` ops are value-semantic (side-effect-free), enabling fusion and sinking; bufferization and `gpu.launch` introduce memory effects and host-device synchronization; `GpuModuleToBinaryPass` invokes external/LLVM target compilers (`ptxas`/NVPTX) controlled by `TargetOptions`.
- **Risks & Unknowns for VURO**:
  - Textual MLIR dialect syntax churn across LLVM major versions requires pinning `mlir-opt`/`mlir-translate` toolchains on `sansha-249` and gating emitted IR with FileCheck tests.
  - Non-trailing scalable vector dimensions (e.g., `vector<4x[8]x128xf32>`) cannot lower to LLVM IR; VURO's `GPU-002` SVE backend must restrict scalability to trailing dimensions.
  - `GPUToSPIRVPass` clones `gpu.module` into `spirv.module` rather than replacing it in place, and Vulkan shader vs. OpenCL kernel capabilities follow distinct module placement rules; VURO's `GPU-003` SPIR-V -> Naga pipeline must pass explicit `#spirv.target_env` with Vulkan shader capabilities.

## How

- Linalg preserves high-level algorithmic structure declaratively via affine indexing maps and iterator types instead of lowering early to loops or raising from C/CFG IR — evidence: `mlir/docs/Rationale/RationaleLinalgDialect.md:449-508`
- Elementwise producer-consumer fusion composes the inverse of the producer's invertible result `AffineMap` with the consumer's indexing map to merge loops without intermediate tensors — evidence: `mlir/lib/Dialect/Linalg/Transforms/ElementwiseOpFusion.cpp:49-76`
- Linalg tiling derives loop ranges directly from composed shape-to-loop `AffineMap`s, strips zero-sized tile dimensions, and emits positive-index compile-time or runtime assertions — evidence: `mlir/lib/Dialect/Linalg/Transforms/Tiling.cpp:43-90`
- Linalg operations implement `DestinationStyleOpInterface` so one-shot bufferization maps `ins`/`outs` tensor operands directly onto in-place `memref` buffers and splices regions without returning values — evidence: `mlir/lib/Dialect/Linalg/Transforms/BufferizableOpInterfaceImpl.cpp:25-92`
- Linalg vectorization rewrites structured tensor slices and ops into `vector.transfer_read`/`vector.transfer_write` pairs with explicit or statically inferred vector shapes, bailing out safely on dynamic unhinted dims or non-unit strides — evidence: `mlir/lib/Dialect/Linalg/Transforms/Vectorization.cpp:62-84`
- Vector dialect separates machine-agnostic Virtual Vector (`n-D` `vector`) transforms from Hardware Vector (`NVVM`, `X86`, `ArmNeon`, `ArmSVE`) and LLVM 1-D vector lowering — evidence: `mlir/docs/Dialects/Vector.md:35-73`
- `ConvertVectorToLLVMPass` runs a strict two-stage lowering: first greedy in-dialect `vector -> vector` progressive rewrites (contractions, masks, rank-1 transfers), then partial dialect conversion to `LLVM` plus conditional `ArmNeon`/`ArmSVE`/`X86` ISA dialects — evidence: `mlir/lib/Conversion/VectorToLLVM/ConvertVectorToLLVMPass.cpp:44-145`
- Multi-dimensional vector transfer ops (`rank > 1`) must be lowered to loops via `VectorToSCF` before `ConvertVectorToLLVMPass` enforces `maxTransferRank=1` — evidence: `mlir/lib/Conversion/VectorToLLVM/ConvertVectorToLLVMPass.cpp:86-87`
- GPU workgroup/private memory attributions are attached at `gpu.func` function scope rather than module globals or `alloca`, making kernel buffer lifetimes explicit in the IR — evidence: `mlir/docs/Dialects/GPU.md:51-67`
- `GpuKernelOutliningPass` isolates `gpu.launch` bodies into `gpu.module`/`gpu.func` symbols, injects explicit `block_id`/`thread_id`/`grid_dim`/`block_dim` ops in fixed order, and sinks pure index computations (`Constant`, `memref.dim`, `arith.select`, `arith.cmpi`) to reduce kernel parameter counts — evidence: `mlir/lib/Dialect/GPU/Transforms/KernelOutlining.cpp:46-100`
- `gpu-lower-to-nvvm-pipeline` enforces a strict three-phase pipeline order (common outlining/target-attach -> nested `gpu.module` NVVM conversion + cast reconciliation -> host `gpu-to-llvm` + `gpu-module-to-binary` + cast reconciliation) and requires explicitly parallel IR upfront — evidence: `mlir/lib/Dialect/GPU/Pipelines/GPUToNVVMPipeline.cpp:42-128`
- Target attachment passes (`NVVMAttachTarget`, `SPIRVAttachTarget`) decouple device architecture metadata (`chip`, `features`, `ptxas-cmd-options`, `#spirv.target_env` version/capabilities/extensions) from kernel IR so `GpuModuleToBinaryPass` can serialize `offloading`/`isa`/`bin`/`fatbin` via `TargetAttrInterface` — evidence: `mlir/lib/Dialect/GPU/Transforms/NVVM/NVVMAttachTarget.cpp:46-75`, `mlir/lib/Dialect/GPU/Transforms/SPIRV/SPIRVAttachTarget.cpp:45-75`, `mlir/lib/Dialect/GPU/Transforms/ModuleToBinary.cpp:38-95`
- `GPUToSPIRVPass` clones `gpu.module` into a sibling `spirv.module` (preserving the original `gpu.module` for host `gpu.launch_func` symbol references) and branches placement on `spirv::Capability::Kernel` vs. Vulkan Shader capabilities — evidence: `mlir/lib/Conversion/GPUToSPIRV/GPUToSPIRVPass.cpp:36-101`
- MLIR-to-LLVM-IR lowering is split into progressive dialect conversion (using `TypeConverter` + `unrealized_conversion_cast` + `-reconcile-unrealized-casts`) followed by thin one-to-one translation via `mlir-translate --mlir-to-llvmir` — evidence: `mlir/docs/TargetLLVMIR.md:3-50`, `mlir/tools/mlir-opt/mlir-opt.cpp:17-24`, `mlir/tools/mlir-translate/mlir-translate.cpp:40-45`

## Why

### Progressive Lowering via Structured `Linalg` Ops Instead of Early Loop Lowering or Polyhedral Raising
- driver: performance and compiler maintainability — HPC loop transformations (tiling, fusion, padding, vectorization) fail or become fragile once high-level parallel/reduction structure is erased into scalar CFGs or generic loops.
- alternatives: lowering directly from frontend HIR to scalar `scf`/`cf`/LLVM IR and relying on LLVM auto-vectorization or polyhedral raising (Polly/ISL) — worse: LLVM cannot reliably reconstruct BLAS/SoA reductions or multi-level cache tiling from scalar CFGs, and polyhedral raising breaks after minor upstream transforms.
- tradeoff: frontend/HIR emitters (`VuroHIR` in `PLT-006`) must preserve structured iteration spaces, affine indexing maps, and destination-passing `outs(...)` operands rather than emitting flat imperative loops.
- significance: establishes VURO's co-design contract between `PLT-006` (`VuroHIR`) and `GPU-002` (`linalg`/`vector` tiling); emitting scalar loops from `VuroHIR` would immediately forfeit fusion, tiling, and AVX-512/GPU offload.
- level: V (`mlir/docs/Rationale/RationaleLinalgDialect.md:449-508`, `mlir/docs/Rationale/RationaleLinalgDialect.md:648-674`)

### Non-Closed Dialect Design (`Linalg` Monotonic Lowering to `SCF` + `Vector`)
- driver: simplicity and composability — enforcing strict algebraic closure under transformations (as in ISL/URUK polyhedral IRs) complicates the IR when tiling and fusion naturally produce imperfectly nested loops.
- alternatives: keeping a single monolithic closed polyhedral IR for all loop levels — worse: forces complex schedule trees and affine-only restrictions that exclude dynamic/ragged/SoA data layouts.
- tradeoff: once a `Linalg` op is tiled into `scf.for`/`scf.forall` or lowered to `vector`, transformations are monotonic (one-way) and higher-level `Linalg`-only rewrites can no longer re-run on the lowered form.
- significance: dictates strict pass-phase ordering in VURO's `PLT-007` and `GPU-002` pipelines (elementwise fusion -> tiling -> vectorization -> bufferization -> loop lowering); reordering passes causes silent optimization loss.
- level: V (`mlir/docs/Rationale/RationaleLinalgDialect.md:648-675`)

### Destination-Passing Style (`DestinationStyleOpInterface`) for Bufferization
- driver: performance and zero-GC memory density (`W2`, `W4`) — tensor-level SSA optimizations need pure value semantics, yet execution must mutate caller-owned slabs/buffers in place without allocating hidden temporaries.
- alternatives: value-returning tensor ops without explicit `outs` init operands, relying on late alias analysis and copy elision — worse: forces conservative heap allocations whenever aliasing cannot be statically disproven.
- tradeoff: every structured `Linalg` op must thread an explicit destination operand (`outs`) even when the output buffer is fully overwritten.
- significance: directly bridges VURO's Mutable Value Semantics (`MVS`) and `Table<T>` columnar slabs (`PLT-004`/`PLT-006`) to zero-allocation MLIR bufferization; dropping `outs` semantics reintroduces hidden temporaries in hot kernels.
- level: V (`mlir/lib/Dialect/Linalg/Transforms/BufferizableOpInterfaceImpl.cpp:24-92`)

### Multi-Dimensional `vector` Types Lowered as Nested Aggregates of 1-D LLVM Vectors
- driver: compatibility with LLVM IR (which only supports 1-D vectors natively) while preserving `n-D` register-tile structure (such as outer-product FMA grids for AVX-512 and tensor cores) in MLIR.
- alternatives: flattening every `n-D` MLIR vector into a single huge 1-D LLVM vector (`<(s_0*...*s_{n-1}) x float>`) — worse: injects pervasive index linearization/delinearization math and obscures sub-vector register tiling from hardware lowering patterns.
- tradeoff: `llvm.extractvalue`/`llvm.insertvalue` on nested aggregates only accept static indices (dynamic indexing on non-minor dimensions forces memory roundtrips), and scalable dimensions (`[N]`) are restricted to the trailing 1-D vector dimension.
- significance: constrains VURO's `GPU-002` micro-kernel vector shapes to static outer tile ranks with hardware-register-width trailing dimensions (e.g., 16x`f32` for 512-bit AVX-512 on `9950X3D2` or `[4]xf32` for Arm SVE).
- level: V (`mlir/docs/Dialects/Vector.md:77-105`, `mlir/docs/Dialects/Vector.md:283-375`)

### Two-Stage `VectorToLLVM` Lowering with Conditional Target ISA Dialects
- driver: modularity and hardware saturation (`W4`, `W5`, `GPU-002`) — core `Vector` dialect patterns must not depend on `LLVM` or target-specific intrinsics, yet final codegen must emit target ISA instructions (`X86` AVX-512, `ArmNeon`, `ArmSVE`) that generic LLVM peepholes miss.
- alternatives: lowering directly from `Linalg` or `Vector` straight to raw LLVM IR intrinsics in one pass — worse: couples high-level vector rewrites to LLVM dialect dependencies and blocks retargeting across x86_64 and ARM64.
- tradeoff: requires explicit pre-lowering (`VectorToSCF` for transfers with `rank > 1`) and explicit pass flags (`--convert-vector-to-llvm="enable-x86=true"` or `enable-arm-neon` / `enable-arm-sve`) per target triple.
- significance: directly governs `PLT-007` and `GPU-002` target-flag dispatch in VURO's cross-compilation driver on `sansha-249`.
- level: V (`mlir/lib/Conversion/VectorToLLVM/ConvertVectorToLLVMPass.cpp:43-90`, `mlir/docs/Dialects/Vector.md:106-118`)

### Function-Scoped GPU Workgroup Memory & Explicit Kernel Outlining
- driver: correctness and analyzability — structuring shared/workgroup buffer lifetimes at `gpu.func` scope prevents implicit cross-kernel communication via module globals and avoids complex `alloca` lifetime analysis, while outlining `gpu.launch` cleanly splits host orchestration from device compilation.
- alternatives: module-level mutable shared-memory globals or arbitrary in-body `alloca` with inter-procedural liveness analysis — worse: permits unsafe cross-launch aliasing assumptions and complicates device serialization.
- tradeoff: kernels cannot implicitly share scratchpad state across separate launches (must pass explicit buffer arguments), and host-computed index values must either be passed as kernel args or legally sunk if pure.
- significance: matches VURO's `effect(pure)` kernel boundary (`GPU-003`): pure host index arithmetic sinks cleanly into outlined kernels (`KernelOutlining.cpp:72-100`), while workgroup scratchpads have lexically bounded lifetimes.
- level: V (`mlir/docs/Dialects/GPU.md:51-67`, `mlir/lib/Dialect/GPU/Transforms/KernelOutlining.cpp:46-100`)

### Decoupled Textual Pipeline (`mlir-opt` Conversion + `mlir-translate` Export) with Target Attributes
- driver: compilation speed, auditability, and multi-GPU retargeting (`DECIDE compiler_spine=rust_hir_plus_decoupled_textual_mlir`, `W7`, `W8`) — separating MLIR dialect conversion (`mlir-opt`) from thin LLVM IR translation (`mlir-translate`) minimizes LLVM IR library coupling, enables textual `FileCheck` inspection at every pass boundary, and lets one outlined `gpu.module` target NVVM (`#nvvm.target` -> PTX/fatbin) or SPIR-V (`#spirv.target_env` -> Vulkan/Naga MSL/DX12).
- alternatives: linking Rust directly against MLIR/LLVM C++ or C-API bindings (`melior`) and constructing in-memory IR directly — worse: triggers multi-minute C++/LLVM link times on every Rust frontend edit, couples Rust builds to LLVM ABI churn, and obscures intermediate pass states without explicit IR dumps.
- tradeoff: incurs textual MLIR serialization/parsing overhead between the Rust frontend and `mlir-opt`/`mlir-translate` subprocesses, and requires pinning exact upstream pass-pipeline flag names per LLVM version.
- significance: validates VURO's frozen `compiler_spine` decision (`PLT-007`, `GPU-003`, `W8` <1.5s Dev build); switching to in-process C-API bindings would break 2-second Rust iteration cycles without improving emitted machine code quality.
- level: V (`mlir/docs/TargetLLVMIR.md:3-50`, `mlir/docs/Dialects/GPU.md:70-115`, `mlir/lib/Dialect/GPU/Transforms/ModuleToBinary.cpp:80-95`)
