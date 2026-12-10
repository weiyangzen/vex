# Vuro 语言深度优化总纲 #06 — 复盘 `M-005`（VuroCore 27/27 全栈封板与 Vuro v2.0 演进路线）

> **跨全栈汇总范围**：综合 [00_after_M-004](00_after_M-004_v8_1to1_learn.md)、[01_after_PLT-008](01_after_PLT-008_lean4_models.md)、[02_after_PLT-009](02_after_PLT-009_runtime_hardening.md)、[03_after_PLT-010](03_after_PLT-010_formal_mbt.md)、[04_after_CIO-005](04_after_CIO-005_napi_hotplug.md)、[05_after_MIG-004](05_after_MIG-004_web_browser.md) 六份单点工程反思，剔除重复项、合并共性根因，沉淀出 **Vuro v1.1 → v2.0 最高 ROI 的 10 项语言级深度优化路线图**。

---

## 一、全栈交叉印证的三大“语言 × 引擎”核心结论

1. **能上移到类型/效应系统的安全约束，绝对不要留给运行时补丁**  
   在 Wave 3 里，`SharedArrayBuffer` 禁 `&mut`、外部缓冲租约 `lease`、不可吞噬 `!Terminate`、`effect(pure)` 免 `memory.grow` 纪元校验、以及 `for i in 0..n` 有界循环免 StackGuard 轮询，全都是 **“加一条极简语法/类型规则，同时换取零运行期开销 + 零漏洞”** 的双赢设计。
2. **Vuro 要同时吃透“现役 Node/浏览器热插拔”和“未来自研原生浏览器”，关键在声明式边界**  
   实测证明：只要语言提供 `@export(napi)`、`extern webidl/wit`、`extern host fn` 与静态 CSR `signal/derived`，同一份零 GC、零 `'a` 生命周期的 `.vuro` 业务/UI 代码，今天可以热插进 Node v22（8x–24x）、Bun 1.3（35x）和 Chrome Wasm（11.14x UI 帧率），明天可以 0 改动直连未来自研浏览器的 `NativeVTable` 与 GPU 合成器。
3. **形式化验证不是事后审计，而是编译器与语言的“外骨骼”**  
   `PLT-008` + `PLT-010` 实测抓出的 5 处实现边界裂缝（Perceus sticky 保护带、零长租约、`zap()` 延迟自增、DMA 投毒位图、UBSan 无符号边界回绕）证明：把有限位宽算术范式与可选 `spec` 状态机契约内建进语言，就能让 AI 写出的代码天然具备“100% 转移格覆盖 + 零 UB”交付质量。

---

## 二、Vuro 语言深度优化 ROI 优先级总表（Top 10）

| 优先级 | 优化项 | 首次暴露来源 | 性能 / 安全 / 生态收益 | 预计改造成本 |
| :---: | :--- | :--- | :--- | :---: |
| **P0-1** | **核心原语补齐**：`u8/i8/u16/i16/f16/u8_clamped` + 零堆分配 `Result<T, E>` + `?` | `M-004`, `PLT-009`, `MIG-004` | 1:1 零拷贝对齐 Web 12 宽度 `TypedArray`、WebGPU `f16`、WIT `result` 与无 panic OOM/JSON 错误通道 | 中（前端 + HIR） |
| **P0-2** | **声明式边界语法**：`extern host fn` + `extern webidl/wit "..."` + `@export(napi \| web)` | `CIO-005`, `MIG-004` | 新增 Web/浏览器 API 毫秒级上线；自动生成防 JSC Nursery 重定位、`noalias` 守卫、Detach/SAB 检查与 C-ABI VTable | 中（前端 + 后端胶水） |
| **P0-3** | **词法租约与共享内存隔离**：`lease(buf) \|view\| { ... }` + `SharedSlice<T>`（仅原子操作） | `M-004`, `PLT-009`, `PLT-010` | 编译期封死 `SharedArrayBuffer` 非原子 UB 与悬垂 `ArrayBuffer` 租约；正交能力位支持 `GrowableSharedArrayBuffer` | 中（类型/借用检查） |
| **P0-4** | **统一零 UB 数值与边界范式**：减法右移无溢出切片校验 + 零 `errno` 纯数学 + 跨引擎默认 `no_fma` + 显式全函数转换（`to_i32_wrap`/`div_checked`） | `PLT-008`, `PLT-010`, `CIO-005` | 消灭 `arith.fptosi` / `INT64_MIN/-1` / `u64` 回绕 UB；四端（ARM64/AVX-512/V8/JSC）100% 比特等价且满宽向量化 | 低（HIR + MLIR 降级） |
| **P0-5** | **不可吞噬 `!Terminate` 效应 + 效应驱动 Safepoint 消除**：`effect(pure, noalloc)` & 有界 `for` 免 StackGuard/Wasm `memory.grow` 轮询 | `M-004`, `PLT-008`, `PLT-009`, `MIG-004` | 杜绝异常捕获误吞沙箱强杀；热 SIMD/Wasm 计算核零安全税 | 低–中（效应检查 + HIR） |
| **P1-6** | **Web 友好静态响应式原语**：`signal` / `derived` 直降扁平拓扑 CSR 脏位图 + SoA 补丁缓冲区 | `MIG-004` | 零 GC、零 VDOM、零 `'a` 生命周期；Wasm 已实测 **11.14x** vs JS Object/VDOM，原生浏览器直达 SIMD 合成 | 中（语法脱糖 + HIR） |
| **P1-7** | **Perceus 30 位 Sticky 保护带 + 显式 `consume`/`unique` 修饰**：拆离 `drop_reuse_local` 与 `drop_reuse_atomic` | `PLT-008`, `PLT-010` | 1 条位检消除并发原子下溢；静态 `unique` 参数完全省去 RC 原子与 sticky 分支 | 低（HIR + runtime_mem） |
| **P1-8** | **统一异构 `@shader(workgroup = N)` 与默认严格 IEEE 自动 SoA**：保序 SoA 无条件启用，并行浮点重排显式 `@fast_math(reassoc)` | `PLT-008`, `MIG-004` | 一份 `Table<T>` 核同时下沉 AVX-512 / Wasm / `.wgsl` WebGPU / CUDA PTX，零隐式精度漂移 | 中（HIR + 后端） |
| **P1-9** | **确定性能力注入 + 零堆分配栈原语**：无隐式全局时钟/随机源、`FixedStack<T, N>` / `BitStack<N>`、`@export(..., batch)`、`@max_depth(N)` | `PLT-009`, `PLT-010`, `CIO-005` | 任意服务与未来浏览器模块天然兼容 DST/DDMIN；解析器单遍 SIMD 无堆分配且编译期免疫递归栈溢出 DoS | 低（标准库 + 前端注解） |
| **P2-10** | **形式化一等契约**：`monotonic enum` + 带编译期非零 `TAG` 的 `HostHandle<T, TAG>` + 可选 `spec machine` 块自动对接 Lean 4 | `PLT-008`, `PLT-009`, `PLT-010`, `MIG-004` | 编译期消灭状态机非法回退与跨接口句柄伪造，并让用户态协议直接拥有 100% Lean 4 覆盖门禁 | 中–高（Wave 4） |

---

## 三、建议的下一阶段落地顺序（Vuro v1.1 → v2.0）
1. **Sprint A（语言内核 v1.1 — 最小改动、最大通畅度）**：落地 `P0-1`（12 宽度原语 + `Result<T, E>`）、`P0-4`（无溢出边界范式 + 零 `errno` / `no_fma` + 显式全函数数值转换）、`P1-7`（30 位 Perceus Sticky 保护带）。
2. **Sprint B（安全与热插拔边界 v1.2 — 消灭胶水与跨界 UB）**：落地 `P0-2`（`extern host fn` + `extern webidl/wit` + `@export(napi | web)`）、`P0-3`（`lease` + `SharedSlice<T>`）、`P0-5`（`!Terminate` + 效应驱动 Safepoint/`memory.grow` 外提）。
3. **Sprint C（Web/自研浏览器 & 可验证系统 v2.0）**：落地 `P1-6`（静态 CSR `signal/derived`）、`P1-8`（统一 `@shader`）、`P1-9`（栈上位图原语 + 确定性能力注入）、`P2-10`（`monotonic enum` + `spec machine` Lean 4 联动）。
