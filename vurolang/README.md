# `vurolang/` — Vuro 语言深度优化反思报告总览

> **定位**：随着 **VuroCore** 引擎蓝图（Wave 3: `M-004` → `M-005`）每完成一项，反向审视 **Vuro 语言自身（`platform/spec/vuro_spec_v1.md`）** 的语法、类型系统、效应格、内存模型与 AI 友好度，沉淀驱动 Vuro v1.1 → v2.0 与 Wave 4 演进的高 ROI 语言优化提案。
>
> **战略宪法与 Wave 4 总纲**：[ARCHITECTURE_CONSTITUTION.md](ARCHITECTURE_CONSTITUTION.md)（已锁定强 Dogfood 铁律、零依赖 C11 + 纯 Rust Wasm32 + MLIR-20 三后端脊梁、以及 Lean 4 `VuroHIR` 翻译验证边界）

## 阶段报告目录

| 序号 | 对应 VuroCore 蓝图项 | 报告文件 | 状态 | 核心语言反思主题 |
| :---: | :--- | :--- | :---: | :--- |
| 00 | `top#M-004`（V8 1:1 源码学习） | [00_after_M-004_v8_1to1_learn.md](00_after_M-004_v8_1to1_learn.md) | ✅ 已完成 | 12 宽度原语 (`u8/i16/f16`)、`Result<T,E>`、`AtomicSlice<T>`、`effect(noalloc/bounded)` |
| 01 | `plt#PLT-008`（Lean 4 可执行状态机） | [01_after_PLT-008_lean4_models.md](01_after_PLT-008_lean4_models.md) | ✅ 已完成 | 无溢出减法右移边界、单调状态枚举、`unique` 消分支、严格 IEEE 自动 SoA |
| 02 | `plt#PLT-009`（运行时安全加固） | [02_after_PLT-009_runtime_hardening.md](02_after_PLT-009_runtime_hardening.md) | ✅ 已完成 | 词法 `lease(...)`、`SharedSlice<T>`、不可捕获 `!Terminate`、`@max_depth` |
| 03 | `plt#PLT-010`（100% 覆盖率锁步 MBT） | [03_after_PLT-010_formal_mbt.md](03_after_PLT-010_formal_mbt.md) | ✅ 已完成 | 一等 `spec machine`、30 位 Perceus Sticky 保护带、正交缓冲能力位、无隐式时钟/随机源、MLIR 商式边界检查 |
| 04 | `cio#CIO-005`（`vuro-napi` Node/Bun 热插拔） | [04_after_CIO-005_napi_hotplug.md](04_after_CIO-005_napi_hotplug.md) | ✅ 已完成 | `@export(napi)` 指针重定址防线、O(k²) `noalias` 满宽 AVX-512、`no_fma+no_errno`、`batch` 融合 |
| 05 | `mig#MIG-004`（`vuro-web` & WebIDL/WIT） | [05_after_MIG-004_web_browser.md](05_after_MIG-004_web_browser.md) | ✅ 已完成 | 一等 `extern webidl/wit` + `extern host fn`、静态 CSR `signal/derived`、`pure` 消 `memory.grow` 校验、统一 `@shader` |
| 06 | `top#M-005`（Wave 3 封板总览） | [06_after_M-005_wave3_synthesis.md](06_after_M-005_wave3_synthesis.md) | ✅ 已完成 | Vuro v1.1 → v2.0 Top-10 深度优化总表与三阶段落地路线图 |
