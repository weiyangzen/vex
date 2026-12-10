# Vuro 语言深度优化反思 #03 — 复盘 `PLT-010`（Lean 4 锁步 100% 覆盖 MBT + 3-Way 语义对照 + ASan/UBSan/TSan）

> **实证基础**：`verify/formal_mbt/`（3,333 LOC，零外部 crates.io 依赖）；驱动编译后的 Lean 4 证明机 `vuro_model_oracle` 与真实 VURO Rust/C 运行时执行 **12,763 步锁步转移**（5 组种子共 63,890 步，0 偏差），达成 **89/89（100.0%）可达状态转移格全命中 + 0/27 证明不可达格误触发**，Delta-Shrinking 实测 `65 步 -> 4 步最小 ABA 反例`，**45/45** 向量通过 `Lean4 == MLIR-20 原生 ELF == V8 JS/Wasm` 三路比特等价对照，且在 `sansha-249` 上通过 **Clang-20 UBSan + ASan/LSan/UBSan + 4 线程 TSan（0 数据竞争、0 内存泄漏、0 UB）**。  
> **核心洞察**：锁步形式化模糊测试 + Sanitizer 像 X 光一样直接照出了“纸面规范 vs 真实底层实现”之间的 **5 个极隐蔽边界语义裂缝**，反推出能让 Vuro 语言本身实现“可验证零 UB、自携带 MBT”的杀手级设计。

---

## 1. 一等 `spec machine { ... }` 语法：让任何 Vuro 模块自动生成 Lean 4 覆盖义务与锁步测试桩
- **实测威力**：仅靠人工单测，没人能系统性打穿“句柄代际 `0xFFFFFFFE -> 0xFFFFFFFF` 退休”、“Perceus `INT32_MAX -> INT32_MIN` 永生饱和”、“`SharedArrayBuffer` 原子读写 + `memory.grow` 并发”、“10,000 层嵌套 JSON DoS + 孤立 UTF-16 代理项”等 89 个边界格；而一旦有了 Lean 4 状态机模型，锁步驱动立刻精准抓出了 **5 处真实的实现与规范细微偏差**（Perceus sticky 保护带、零长租约短路、延迟 `zap()` 代际自增、DMA 投毒位图、软配额 `>=` vs `>`）。
- **语言优化建议**：
  - 在 Vuro v2 中引入可选轻量 `spec` 块，允许关键系统组件（连接池、协议状态机、沙箱管理器）声明有限状态转移契约，编译器一键导出：
    1. Lean 4 证明骨架与 `coverage_obligations.json`；
    2. 零样板 `SplitMix64` + Delta-Shrinking（DDMIN）锁步测试驱动。
  - **收益**：把 Vuro 从“快语言”升级为“**AI 写完即带 100% 转移格数学覆盖证明的高可信系统语言**”。

## 2. 统一 Perceus 30 位 Sticky 保护带（`rc <= -0x4000_0000`）与拆离本地/原子复用指令
- **锁步抓到的真实差异**：`perceus.rs` 为了防多线程并发 `fetch_sub(1)` 越过 `i32::MIN` 发生有符号下溢，在 `promoteAtomic` 时把阈值设在 `RC_STICKY = -0x4000_0000`（留出 10 亿宽保护带），而模型最初用单点 `INT32_MIN`。
- **语言与 IR 优化建议**：
  - 在 Vuro 规范与 `VuroHIR`/MLIR 降级层正式统一 **30 位 Sticky 保护带**（只需检查最高 2 位即可识别 sticky，一条指令解决并发下溢风险）；
  - 在 HIR 显式区分 `drop_reuse_local`（`rc == 0`，0 原子 RMW）与 `drop_reuse_atomic`（`rc == -1` + `Acquire` 栅栏），彻底杜绝共享转独占时的内存序数据竞争。

## 3. 正交能力位图替代互斥枚举：原生支持 `GrowableSharedArrayBuffer` 与 Wasm Shared Memory
- **锁步抓到的真实差异**：验证 `S17`（零长立即销毁）时发现 `buffer_lease.rs` 在 `byte_len == 0` 销毁后仍允许 `acquire_lease()` 走 `Attached -> Pinned`；同时把 `Attached / Resizable / Wasm / Shared / Immutable` 建模成互斥单状态会阻断“可扩容共享内存（`Shared + WasmGrow`）”。
- **语言优化建议**：
  - 在 Vuro 缓冲区类型系统中采用**正交静态能力位**（`Buf<T, cap = Owned | Shared | Growable | Immutable>`），同时对 `len == 0` 的零大小切片/租约在编译期静态短路为无操作（0 原子计数、0 指针解引用）。

## 4. 面向确定性仿真的一等 `effect(sim)` 与无全局状态隐式随机源
- **实测体验**：`PLT-010` 与 `CIO-001` DST 能用 `--seed 42` 100% 复现 63,890 步并发转移、并在 4 步内把 65 步失败轨迹收缩为最小反例，核心前提是所有时间/随机/哈希种子（`--hash-seed`、`SplitMix64`、`SimBackend`）全部显式注入。
- **语言优化建议**：
  - 在 Vuro 的 `effect(io)` 下细分确定性仿真上下文或强制**无隐式全局 `rand()` / `now()`**——所有时钟、熵源、任务调度器必须作为显式能力参数传入。
  - **收益**：任意 Vuro 服务（含未来浏览器事件循环与网络栈）无需改写业务逻辑即可直接跑 100% 可重放的 DST 与 DDMIN 最小反例收缩。

## 5. MLIR 后端强制“商式无溢出边界检查”消除 Release 模式隐藏 UB
- **UBSan 实测抓到的坑**：C11 UBSan 直接在 `w == 1` 的极限输入下抓出了 `(UINT64_MAX / w) + 1` 无符号回绕；这与 `PLT-008` Lean 4 证明的减法右移范式相互印证。
- **语言与后端优化建议**：
  - 在 `platform/mlir_backend/` 中将所有切片/视图/缓冲越界检查强制降级为 `off <= buf_len && len <= (buf_len - off) / sizeof(T)`（对 2 的幂自动强度削减为右移 `>> log2(sizeof(T))`），并在 Release CI 流水线中固定纳入 `clang-20 -fsanitize=undefined` + `TSan` 作为后端回归门禁。

---

## 本阶段优先级排序（ROI）
1. **P0**：统一 30 位 Perceus Sticky 保护带 + 拆离 `drop_reuse_local` / `drop_reuse_atomic`（修复并发内存序隐患 + 1 条位检指令）
2. **P0**：MLIR 后端强制商式/右移无溢出边界检查 + CI 固化 UBSan/ASan/TSan 回归
3. **P1**：正交缓冲区能力位 `Buf<T, Shared | Growable>` + 零长视图静态短路
4. **P1**：无隐式全局时钟/随机源的显式能力注入（天生兼容 DST 与 DDMIN 最小反例收缩）
5. **P2**：可选 `spec machine` 语法块自动对接 Lean 4 覆盖义务
