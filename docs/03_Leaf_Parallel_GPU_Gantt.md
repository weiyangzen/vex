# 03_Leaf_Parallel_GPU — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/03_Leaf_Parallel_GPU_Blueprint.md` (`blueprint_id: gpu`, `sha256: b164d401322d36c7`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **4** | Accepted `[x]`: **4** | Submitted `[_]`: **0** | Open `[ ]`: **0** | Total Est LOC: **13,159**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L3` | `[x]` | `GPU-001` | Build M:N Work-Stealing multi-core scheduler and `effect(pure)` auto-parallel lowering saturating 9950X3D2 32 threads (beats V8 on `W6`) | `2,750 / loc<3500` | `[plt#PLT-001, plt#PLT-007]` | `verify/gates/GPU-001.sh` |
| `L3` | `[x]` | `GPU-002` | Build MLIR `linalg`/`vector` auto-tiling and AVX-512/NEON/SVE SIMD micro-kernel lowering passes | `2,244 / loc<3000` | `[plt#PLT-007]` | `verify/gates/GPU-002.sh` |
| `L4` | `[x]` | `GPU-003` | Build unified GPU offload backend (MLIR `gpu` -> CUDA NVVM/PTX for RTX 3090 + SPIR-V -> Naga Metal MSL/DX12/Vulkan, beats V8 on `W7`) | `4,215 / loc<4500` | `[GPU-001, GPU-002]` | `verify/gates/GPU-003.sh` |
| `L7` | `[x]` | `GPU-004` | Dogfood Phase 1b: compile real `.vuro` `@shader(workgroup = N)` kernels directly to CUDA PTX (retiring hand-written `w7_cuda.cu` prototype), `.wgsl`, and SPIR-V with live RTX 3090 parity & `ABBA/BAAB` verification | `3,950 / loc<4000` | `[GPU-003, plt#PLT-011, plt#PLT-013]` | `verify/gates/GPU-004.sh` |

```mermaid
flowchart LR
    GPU_001["GPU-001 [x]"]
    GPU_002["GPU-002 [x]"]
    GPU_003["GPU-003 [x]"]
    GPU_004["GPU-004 [x]"]
    GPU_001 --> GPU_003
    GPU_002 --> GPU_003
    GPU_003 --> GPU_004
```
