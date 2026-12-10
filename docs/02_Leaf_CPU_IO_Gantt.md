# 02_Leaf_CPU_IO — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/02_Leaf_CPU_IO_Blueprint.md` (`blueprint_id: cio`, `sha256: 83d78dfa02dda6ce`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **6** | Accepted `[x]`: **6** | Submitted `[_]`: **0** | Open `[ ]`: **0** | Total Est LOC: **18,059**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L3` | `[x]` | `CIO-001` | Implement zero-copy completion async runtime (`io_uring`/`kqueue`/`IOCP`) + Deterministic Simulation Testing (DST) oracle harness | `3,078 / loc<4000` | `[plt#PLT-001, plt#PLT-003, plt#PLT-007]` | `verify/gates/CIO-001.sh` |
| `L4` | `[x]` | `CIO-002` | Implement compile-time schema-specialized SIMD JSON/HTTP/binary codecs and UTF-8/BLAKE3 scan pipelines (beats V8 on `W3`, `W5`) | `2,732 / loc<3500` | `[CIO-001, plt#PLT-004]` | `verify/gates/CIO-002.sh` |
| `L4` | `[x]` | `CIO-003` | Optimize cold-start binary layout, dead-strip packaging, and 1,000-sandbox RSS density (beats V8 on `W1`, `W2`, `W4`) | `1,718 / loc<2500` | `[plt#PLT-004, plt#PLT-007]` | `verify/gates/CIO-003.sh` |
| `L4` | `[x]` | `CIO-004` | Build zero-copy C-ABI and Wasm Component Model native ecosystem interop layer | `2,640 / loc<3000` | `[CIO-001, plt#PLT-007]` | `verify/gates/CIO-004.sh` |
| `L5` | `[x]` | `CIO-005` | Build zero-copy Node-API (N-API v8) hot-plug bridge (`vuro-napi` `.node` addon) with `ExternalBufferLease` guards & live Node v22/Bun paired ABBA/BAAB speedup verification | `3,950 / loc<4000` | `[CIO-002, CIO-003, CIO-004, plt#PLT-009]` | `verify/gates/CIO-005.sh` |
| `L7` | `[x]` | `CIO-006` | Dogfood Phase 1: compile real `.vuro` `@export(napi)` modules directly to `.node` (retiring hand-written C11 `kernels.c` prototype) + ship single-command multi-tenant `VURO Edge Sandbox Runner` (`vuro serve`) verified live on `sansha-249` | `3,941 / loc<4500` | `[CIO-005, plt#PLT-011, plt#PLT-012, plt#PLT-013]` | `verify/gates/CIO-006.sh` |

```mermaid
flowchart LR
    CIO_001["CIO-001 [x]"]
    CIO_002["CIO-002 [x]"]
    CIO_003["CIO-003 [x]"]
    CIO_004["CIO-004 [x]"]
    CIO_005["CIO-005 [x]"]
    CIO_006["CIO-006 [x]"]
    CIO_001 --> CIO_002
    CIO_001 --> CIO_004
    CIO_002 --> CIO_005
    CIO_003 --> CIO_005
    CIO_004 --> CIO_005
    CIO_005 --> CIO_006
```
