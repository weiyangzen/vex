# 04_Leaf_Migrate — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/04_Leaf_Migrate_Blueprint.md` (`blueprint_id: mig`, `sha256: ce019eb700c276b3`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **5** | Accepted `[x]`: **5** | Submitted `[_]`: **0** | Open `[ ]`: **0**

| Layer | Mark | ID | Title | Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L3` | `[x]` | `MIG-001` | Build offline `b3ehive learn transform` TS/JS -> `Vex` codemod with automatic `Pool<T>`/`Table<T>` refactoring suggestions | `loc<3500` | `[plt#PLT-001, plt#PLT-005, plt#PLT-007]` | `verify/gates/MIG-001.sh` |
| `L4` | `[x]` | `MIG-002` | Build automated V8 vs `Vex` differential fuzzer verifying semantic parity and speedup multipliers | `loc<2500` | `[MIG-001]` | `verify/gates/MIG-002.sh` |
| `L4` | `[x]` | `MIG-003` | Build 9950X3D2 single-host cross-OS release matrix (Linux x86_64/ARM64/RISC-V, Windows, macOS/iOS, Android, WASI) and verify `W8` compile speed | `loc<2500` | `[plt#PLT-003, plt#PLT-007]` | `verify/gates/MIG-003.sh` |
| `L5` | `[x]` | `MIG-004` | Build browser & future-browser web layer (`vex-web`: declarative `WebIDL/WIT -> VEX` instant API generator + reactive `Signal<T>`/`Handle<Node>` SoA scene tree + `.wasm`/`name` + `.wgsl` WebGPU + auto `.mjs`/`.d.ts`) verified live in V8 WebAssembly & native C-ABI parity | `loc<4800` | `[MIG-002, MIG-003, plt#PLT-009]` | `verify/gates/MIG-004.sh` |
| `L7` | `[x]` | `MIG-005` | Dogfood Phase 2: upgrade pure-Rust Wasm32 emitter to a zero-LLVM `VexHIR -> Wasm32` compiler (retiring hand-assembled bytecode prototype) + ship interactive 10,000-node `.vx` Web Canvas/Grid Demo (`signal`/`derived` + `extern webidl/wit`, V8 Wasm == C11 native parity) | `loc<4800` | `[MIG-004, plt#PLT-011, plt#PLT-012, plt#PLT-013]` | `verify/gates/MIG-005.sh` |

```mermaid
flowchart LR
    MIG_001["MIG-001 [x]"]
    MIG_002["MIG-002 [x]"]
    MIG_003["MIG-003 [x]"]
    MIG_004["MIG-004 [x]"]
    MIG_005["MIG-005 [x]"]
    MIG_001 --> MIG_002
    MIG_002 --> MIG_004
    MIG_003 --> MIG_004
    MIG_004 --> MIG_005
```
