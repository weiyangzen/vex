# Vuro 语言深度优化反思 #01 — 复盘 `PLT-008`（Lean 4 五大有限位宽可执行状态机与证明）

> **实证基础**：`formal/Specs/Models/*` + `formal/Proofs/VuroModel/*`（47 条公理纯净定理、0 `sorry`/0 自定义公理/0 `native_decide`、`VuroModel.model_soundness` 经 `leanchecker` 内核认证，导出 116 个覆盖格：89 可达 + 27 形式化证明不可达）  
> **核心洞察**：在把 V8/VuroCore 运行时核心原语逐比特敲进 Lean 4 有限位宽证明的过程中，我们直接抓到了 **5 个只有靠形式化证明才暴露出来的深层语言/IR 优化点**。

---

## 1. 切片/视图边界检查统一采用“减法 + 右移”无溢出范式（`typed_array_no_wrap`）
- **证明中发现的坑**：直观写法 `offset + len * elem_width <= buf_len` 在 `u64` 有限位宽下存在绕回漏洞（例如 `f64` 宽度 8、`len = 2^61 + 1` 时乘法直接溢出回绕成极小数并绕过越界检查）；同时 Wasm 65,536 页 = 4 GiB 恰好撑爆 `u32` 字节长度，必须用 `u64`。
- **语言与 IR 优化建议**：
  - 将 `VuroHIR` 中所有 `Slice<T>`、`Table<T>`、`TypedArray` 视图边界检查统一正规化为：
    ```text
    offset <= buf_len && len <= (buf_len - offset) >> log2(sizeof(T))
    ```
  - **收益**：在 Lean 4 下与无限精度自然数不等式**严格双射等价**，零溢出风险，且编译后比 `checked_mul + checked_add` 少 2 条分支指令。

## 2. 单调状态格（Monotonic State Enum）防竞态降级（`poisoned_slab_never_leased`）
- **证明中发现的坑**：在证明 `IoReactorModel` 的 DMA 缓冲区隔离性时，形式化证明直接抓到一个隐蔽竞态——当宿主的异步 `poisonSlab` 与完成队列的 `completeOp(poison=false)` 并发到达时，直接覆盖写回 `.free` 会把已投毒的脏 DMA 内存重新借出！必须用单调格合并 `cur == .poisoned || poison`。同样，句柄表通过维护双条件不变量 `retired <-> gen == 0xFFFFFFFF`，可把 32 位代际回绕防 ABA 压缩成单条 `gen >= 0xFFFFFFFE` 判断。
- **语言优化建议**：
  - 在 Vuro 语言中支持声明轻量 **`monotonic enum`**（状态只能沿偏序前进，降级转移直接在类型检查期报错）：
    ```vuro
    monotonic enum SlabState { Free < Leased < Poisoned }
    ```
  - **收益**：把 DMA/沙箱/租约状态机的“非法回退”Bug 消灭在前端类型检查阶段，零运行期额外开销。

## 3. 零基准有符号 `i32` Perceus 快路径与显式 `unique` 参数修饰（`perceus_i32_soundness`）
- **证明中发现的坑**：在 `PerceusI32Model` 中，将引用计数定义为 `rc == 0`（独占）/ `rc > 0`（本地共享）/ `INT32_MIN < rc < 0`（原子共享）/ `rc == INT32_MIN`（永生 sticky），只需单条符号比较 `rc >= 0` 即可完全跳过原子 RMW；同时证明揭示 `dropReuse` 必须严格门控在 `rc == 0`，绝不能在无 acquire 栅栏的情况下把原子 `-1` 当独占块就地复用。
- **语言优化建议**：
  - 允许在函数签名中标注消费型独占参数 `consume x: Table<T>`（或在 MVS 末次使用时自动推导为 `unique`）。
  - **收益**：对静态已知 `unique` 的参数，编译器可完全消除 `rc >= 0` 与 `INT32_MIN` sticky 分支，FBIP 就地复用退化为 0 额外指令的直接覆写。

## 4. 严格 IEEE-754 下的“无条件自动 SoA” vs 显式 `@fast_math` 注解（`aos_soa_equiv` & `float_sign_and_nan`）
- **证明中发现的坑**：
  - 形式化证明确认：保持迭代顺序的 **AoS ↔ SoA 列式转置与过滤更新** 在**严格 IEEE-754** 下就是比特精确等价的（根本不需要开 `-ffast-math`！）；
  - 但看似无害的代数化简 `x + (+0.0) -> x` 在 `x = -0.0` 时**比特错误**（只有 `x + (-0.0) -> x` 才保符号），`x == x -> true` 在 `NaN` 时错误。
- **语言优化建议**：
  - 在 `VuroHIR` 中默认**无条件启用**保序 SoA 布局与 Deforestation 融合（100% 严格 IEEE 安全）；
  - 仅在用户/AI 显式标注 `@fast_math(reassoc)` 的函数/规约（如 `.sum(...)` 并行 SIMD 归约树）才允许浮点结合律重排，彻底避免“静默语义漂移”。

## 5. 把 `coverage_obligations.json` 反向变成语言级 `spec` 契约能力
- **实测启示**：`PLT-008` 证明了“模型即测试大纲”威力巨大——116 个状态转移格中 27 个被数学证明永不可达，剩下 89 个成为 `PLT-010` 100% 强制命中清单。
- **语言优化建议**：
  - 未来可在 Vuro 标准库/语言层提供可选 `invariant(...)` 与轻量有限状态机语法，使关键协议代码（解析器、连接池、渲染管线）可直接导出 Lean 4 覆盖义务与锁步验证桩。

---

## 本阶段优先级排序（ROI）
1. **P0**：HIR 统一采用 `offset <= buf && len <= (buf - offset) >> shift` 无溢出边界范式（安全 + 少分支双赢）
2. **P0**：明确“保序自动 SoA 默认严格 IEEE，重排归约显式 `@fast_math`”语言契约
3. **P1**：`consume` / `unique` 末次使用静态消除 Perceus 原子与 sticky 分支
4. **P2**：`monotonic enum` 防止并发/沙箱状态机非法回退降级
