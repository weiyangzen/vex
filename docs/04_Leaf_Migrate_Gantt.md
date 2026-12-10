# 04_Leaf_Migrate — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/04_Leaf_Migrate_Blueprint.md` (`blueprint_id: mig`, `sha256: 7574ff7f6fe9de9b`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **10** | Accepted `[x]`: **10** | Submitted `[_]`: **0** | Open `[ ]`: **0** | Total Est LOC: **35,321**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L11` | `[x]` | `MIG-006` | Upgrade JS/TS Frontend to Full ES2024 + TypeScript 5.x + JSX/TSX Parser & Control-Flow Type Narrower (Apache-2.0/MIT `oxc` AST or equivalent full grammar with generics, destructuring, spread, template literals, optional chaining, regex literals, classes/private fields, `enum`, `switch`, `.d.ts` resolution — retiring 686-LOC toy `ts_parser.rs` while keeping `platform/*` 0 external crates) | `4,200 / loc<4800` | `[top#M-007, MIG-001, plt#PLT-021]` | `verify/gates/MIG-006.sh` |
| `L11` | `[x]` | `MIG-007` | Build Single-Source `vuro adapt` 3-Tier Hybrid JS/TS Partitioner & `vuro absorb` NPM Dependency Evaporator (splits any real repo into Tier A Pure `.vuro` + Tier B `VuroWebABI v1` `.vuro` + Tier C Dynamic JS Fallback over zero-copy `VuroHostABI v2`/N-API/ESM glue, AND AOT-absorbs pure TS/JS npm packages into zero-`node_modules` hermetic `.vuro`/`.vrb` bundles) | `4,100 / loc<4800` | `[MIG-006, plt#PLT-015, plt#PLT-021, plt#PLT-022, plt#PLT-023, plt#PLT-025, plt#PLT-026]` | `verify/gates/MIG-007.sh` |
| `L11` | `[x]` | `MIG-008` | Build Orthogonal `6×6` (36-Case) Migration Speedup Showcase Matrix & Test262 Parity Oracle (anti-Cartesian: 1 unified `ABBA/BAAB` differential runner driving 36 real-world TS->VURO cases across API/Schema, AI/RAG, 120Hz UI/CRDT, FinTech/ETL, ECS/WebGPU, and Serverless Bill-Slashers + Test262 static-subset conformance with `0` semantic divergence vs V8) | `3,900 / loc<4800` | `[MIG-002, MIG-005, MIG-007, plt#PLT-022, plt#PLT-023]` | `verify/gates/MIG-008.sh` |
| `L11` | `[x]` | `MIG-009` | Build 2-Tier Vibe-Coder Online Adaptation Studio & Sandboxed Speedup Proof Service (Tier 1: `<2 MB` pure in-browser Wasm instant TS->VURO playground with `0` code upload; Tier 2: `PLT-017` OS-sandboxed `vuro adapt --serve` benchmark runner emitting signed `Speedup & Cloud-Bill Savings` cards + 1-click GitHub PR generator + product-agnostic configurable `host_launch_uri_template` (`web+vrb://`), 100% Apache-2.0 self-hostable) | `3,800 / loc<4800` | `[MIG-007, MIG-008, plt#PLT-017, plt#PLT-020, plt#PLT-022]` | `verify/gates/MIG-009.sh` |
| `L13` | `[x]` | `MIG-010` | Build Full-Stack TS+NPM -> Pure Sovereign VURO Graduation Pipeline & 12 Zero-JS/Zero-NPM Reference Apps (automated Tier-C dynamic-JS burn-down codemods + 12 full-stack web/API/agent/GPU apps compiled under `PLT-024` `--pure-sovereign` with `0` `.js`, `0` `node_modules`, formal `pre/post` contracts & `ABBA/BAAB` speedup receipts) | `4,000 / loc<4800` | `[top#M-008, MIG-008, MIG-009, plt#PLT-024]` | `verify/gates/MIG-010.sh` |
| `L3` | `[x]` | `MIG-001` | Build offline `b3ehive learn transform` TS/JS -> `Vuro` codemod with automatic `Pool<T>`/`Table<T>` refactoring suggestions | `3,105 / loc<3500` | `[plt#PLT-001, plt#PLT-005, plt#PLT-007]` | `verify/gates/MIG-001.sh` |
| `L4` | `[x]` | `MIG-002` | Build automated V8 vs `Vuro` differential fuzzer verifying semantic parity and speedup multipliers | `1,920 / loc<2500` | `[MIG-001]` | `verify/gates/MIG-002.sh` |
| `L4` | `[x]` | `MIG-003` | Build 9950X3D2 single-host cross-OS release matrix (Linux x86_64/ARM64/RISC-V, Windows, macOS/iOS, Android, WASI) and verify `W8` compile speed | `1,808 / loc<2500` | `[plt#PLT-003, plt#PLT-007]` | `verify/gates/MIG-003.sh` |
| `L5` | `[x]` | `MIG-004` | Build browser & future-browser web layer (`vuro-web`: declarative `WebIDL/WIT -> VURO` instant API generator + reactive `Signal<T>`/`Handle<Node>` SoA scene tree + `.wasm`/`name` + `.wgsl` WebGPU + auto `.mjs`/`.d.ts`) verified live in V8 WebAssembly & native C-ABI parity | `3,926 / loc<4800` | `[MIG-002, MIG-003, plt#PLT-009]` | `verify/gates/MIG-004.sh` |
| `L7` | `[x]` | `MIG-005` | Dogfood Phase 2: upgrade pure-Rust Wasm32 emitter to a zero-LLVM `VuroHIR -> Wasm32` compiler (retiring hand-assembled bytecode prototype) + ship interactive 10,000-node `.vuro` Web Canvas/Grid Demo (`signal`/`derived` + `extern webidl/wit`, V8 Wasm == C11 native parity) | `4,562 / loc<4800` | `[MIG-004, plt#PLT-011, plt#PLT-012, plt#PLT-013]` | `verify/gates/MIG-005.sh` |

```mermaid
flowchart LR
    MIG_001["MIG-001 [x]"]
    MIG_002["MIG-002 [x]"]
    MIG_003["MIG-003 [x]"]
    MIG_004["MIG-004 [x]"]
    MIG_005["MIG-005 [x]"]
    MIG_006["MIG-006 [x]"]
    MIG_007["MIG-007 [x]"]
    MIG_008["MIG-008 [x]"]
    MIG_009["MIG-009 [x]"]
    MIG_010["MIG-010 [x]"]
    MIG_001 --> MIG_002
    MIG_002 --> MIG_004
    MIG_003 --> MIG_004
    MIG_004 --> MIG_005
    MIG_001 --> MIG_006
    MIG_006 --> MIG_007
    MIG_002 --> MIG_008
    MIG_005 --> MIG_008
    MIG_007 --> MIG_008
    MIG_007 --> MIG_009
    MIG_008 --> MIG_009
    MIG_008 --> MIG_010
    MIG_009 --> MIG_010
```
