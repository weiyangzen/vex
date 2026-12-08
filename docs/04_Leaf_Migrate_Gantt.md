# 04_Leaf_Migrate — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/04_Leaf_Migrate_Blueprint.md` (`blueprint_id: mig`, `sha256: 6f0e430ab5a1cf6e`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **8** | Accepted `[x]`: **5** | Submitted `[_]`: **0** | Open `[ ]`: **3**

| Layer | Mark | ID | Title | Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L11` | `[ ]` | `MIG-006` | Upgrade JS/TS Frontend to Full ES2024 + TypeScript 5.x + JSX/TSX Parser & Control-Flow Type Narrower (Apache-2.0/MIT `oxc` AST or equivalent full grammar with generics, destructuring, spread, template literals, optional chaining, regex literals, classes/private fields, `enum`, `switch`, `.d.ts` resolution — retiring 686-LOC toy `ts_parser.rs`) | `loc<4800` | `[top#M-007, MIG-001, plt#PLT-021]` | `verify/gates/MIG-006.sh` |
| `L11` | `[ ]` | `MIG-007` | Build 3-Tier Hybrid JS/TS Partitioner & Zero-Copy Interop Compiler (Tier A Pure Static AOT `.vx` + Tier B `VexWebABI v1` Host-Bridged `.vx` + Tier C Dynamic JS Fallback Partition for `eval`/`Proxy`/`with`/dynamic npm packages with auto-generated zero-copy `VexHostABI v2`/N-API/ESM glue — retiring stub `vex_emit.rs` shims) | `loc<4800` | `[MIG-006, plt#PLT-015, plt#PLT-021, plt#PLT-022, plt#PLT-023]` | `verify/gates/MIG-007.sh` |
| `L11` | `[ ]` | `MIG-008` | Build JS/TS Semantic Completeness & Ecosystem Parity Oracle (Test262 static-subset conformance suite + Top-50 real npm algorithm/UI/codec library V8-vs-VEX differential oracle + `.vxb`/Wasm+JS progressive fallback parity gate) | `loc<4500` | `[MIG-002, MIG-005, MIG-007, plt#PLT-022, plt#PLT-023]` | `verify/gates/MIG-008.sh` |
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
    MIG_006["MIG-006 [ ]"]
    MIG_007["MIG-007 [ ]"]
    MIG_008["MIG-008 [ ]"]
    MIG_001 --> MIG_002
    MIG_002 --> MIG_004
    MIG_003 --> MIG_004
    MIG_004 --> MIG_005
    MIG_001 --> MIG_006
    MIG_006 --> MIG_007
    MIG_002 --> MIG_008
    MIG_005 --> MIG_008
    MIG_007 --> MIG_008
```
