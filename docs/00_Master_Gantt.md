# 00_Master — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/00_Master_Blueprint.md` (`blueprint_id: top`, `sha256: 7561d0b8feb673d6`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **8** | Accepted `[x]`: **6** | Submitted `[_]`: **0** | Open `[ ]`: **2**

| Layer | Mark | ID | Title | Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[x]` | `M-001` | Execute 7-repo surgical `b3ehive learn` (`depth=why`) and lock `canon/manifest.tsv` plus `instruments.tsv` | `loc<3000` | `[]` | `verify/gates/M-001.sh` |
| `L10` | `[ ]` | `M-007` | Wave 5 Open-Core `Vex v1.3` Ecosystem Compatibility & Real-OS-Sandbox Closure: accept Apache-2.0 `VexHostABI v2` (`PLT-015`), streaming SIMD byte cursors (`PLT-014`), persistent `SoaStore` (`PLT-016`), real OS sandboxing (`PLT-017`), open protocol WIT IDLs (`PLT-018`), async TLS/TCP reactor (`PLT-019`), dev/AI-agent compat pack (`PLT-020`), and 42/42 `StackCert.lean` | `loc<1500` | `[M-006, plt#PLT-014, plt#PLT-015, plt#PLT-016, plt#PLT-017, plt#PLT-018, plt#PLT-019, plt#PLT-020]` | `verify/gates/M-007.sh` |
| `L12` | `[ ]` | `M-008` | Wave 6 General-Purpose App Readiness & Industrial Hybrid JS/TS Transpilation Closure: accept `Vex v1.4` language/stdlib (`PLT-021`), `.vxb` package/module format (`PLT-022`), batch `WebIDL -> VexWebABI v1` & `VexUI` protocol (`PLT-023`), industrial ES2024/TS 5.x parser (`MIG-006`), 3-tier Hybrid JS↔VEX partitioner (`MIG-007`), Test262 + Top-50 npm semantic parity oracle (`MIG-008`), and 49/49 `StackCert.lean` | `loc<1500` | `[M-007, plt#PLT-021, plt#PLT-022, plt#PLT-023, mig#MIG-006, mig#MIG-007, mig#MIG-008]` | `verify/gates/M-008.sh` |
| `L4` | `[x]` | `M-002` | Wave 1 Closure: accept `W1/W2/W4/W8` full-spectrum baseline beats on `sansha-249` (cold start, density, SoA/SIMD, parallel self-compile) | `loc<1000` | `[M-001, plt#PLT-007, cio#CIO-003]` | `verify/gates/M-002.sh` |
| `L4` | `[x]` | `M-003` | Wave 2 Full-Spectrum Closure: accept all 8 oracles (`W1-W8`), Lean 4 `StackCert`, and cross-OS release artifacts from `sansha-249` | `loc<1500` | `[M-002, cio#CIO-004, gpu#GPU-003, mig#MIG-003]` | `verify/gates/M-003.sh` |
| `L4` | `[x]` | `M-004` | Execute 1:1 `b3ehive learn` (`depth=why`) across 16 core V8 source files (8 subsystems) and synthesize VEX-vs-V8 gap & Lean 4 obligation matrix | `loc<4500` | `[M-001, M-003]` | `verify/gates/M-004.sh` |
| `L5` | `[x]` | `M-005` | Wave 3 Closure: accept 100% Lean 4 state-machine transition coverage (`PLT-010`), hardened platform (`PLT-009`), live Node N-API (`CIO-005`) & Web Wasm/WGSL (`MIG-004`) hot-plug bridges, and 27/27 `StackCert.lean` | `loc<1500` | `[M-004, plt#PLT-010, cio#CIO-005, mig#MIG-004]` | `verify/gates/M-005.sh` |
| `L8` | `[x]` | `M-006` | Wave 4 Dogfood & Translation-Validation Closure: accept `.vx` v1.1–v1.2 single-source-of-truth replacements across Edge/N-API (`CIO-006`), GPU `@shader` (`GPU-004`), and pure-Rust Wasm Web Demo (`MIG-005`), Lean 4 `VexHirTV.hir_passes_sound` (`PLT-013`), and 34/34 `StackCert.lean` | `loc<1500` | `[M-005, plt#PLT-013, cio#CIO-006, gpu#GPU-004, mig#MIG-005]` | `verify/gates/M-006.sh` |

```mermaid
flowchart LR
    M_001["M-001 [x]"]
    M_002["M-002 [x]"]
    M_003["M-003 [x]"]
    M_004["M-004 [x]"]
    M_005["M-005 [x]"]
    M_006["M-006 [x]"]
    M_007["M-007 [ ]"]
    M_008["M-008 [ ]"]
    M_001 --> M_002
    M_002 --> M_003
    M_001 --> M_004
    M_003 --> M_004
    M_004 --> M_005
    M_005 --> M_006
    M_006 --> M_007
    M_007 --> M_008
```
