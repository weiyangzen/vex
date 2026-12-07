# 00_Master — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/00_Master_Blueprint.md` (`blueprint_id: top`, `sha256: 89ea064c4b0a077a`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **3** | Accepted `[x]`: **2** | Submitted `[_]`: **0** | Open `[ ]`: **1**

| Layer | Mark | ID | Title | Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[x]` | `M-001` | Execute 7-repo surgical `b3ehive learn` (`depth=why`) and lock `canon/manifest.tsv` plus `instruments.tsv` | `loc<3000` | `[]` | `verify/gates/M-001.sh` |
| `L4` | `[x]` | `M-002` | Wave 1 Closure: accept `W1/W2/W4/W8` full-spectrum baseline beats on `sansha-249` (cold start, density, SoA/SIMD, parallel self-compile) | `loc<1000` | `[M-001, plt#PLT-007, cio#CIO-003]` | `verify/gates/M-002.sh` |
| `L4` | `[ ]` | `M-003` | Wave 2 Full-Spectrum Closure: accept all 8 oracles (`W1-W8`), Lean 4 `StackCert`, and cross-OS release artifacts from `sansha-249` | `loc<1500` | `[M-002, cio#CIO-004, gpu#GPU-003, mig#MIG-003]` | `verify/gates/M-003.sh` |

```mermaid
flowchart LR
    M_001["M-001 [x]"]
    M_002["M-002 [x]"]
    M_003["M-003 [ ]"]
    M_001 --> M_002
    M_002 --> M_003
```
