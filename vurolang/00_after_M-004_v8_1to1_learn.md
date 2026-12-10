# Vuro 语言深度优化反思 #00 — 复盘 `M-004`（V8 16 文件 1:1 源码学习）

> **对照基线**：`platform/spec/vuro_spec_v1.md`（Vuro v1.0） vs `docs/learn/v8_gap_matrix.md`（G01–G13）  
> **核心结论**：Vuro v1.0 在计算密度（`Table<T>` SoA + Deforestation）和零 GC 内存（`Pool/Handle` + MVS）上已经彻底甩开 V8，但 1:1 拆完 V8 底层后，暴露出 **5 个直接靠语言设计就能把运行时开销和漏洞消灭在编译期** 的高 ROI 优化点。

---

## 1. 补齐 12 宽度 Web/SIMD/AI 原语类型（对应 `G07`, `G08`）
- **现状痛点**：Vuro v1.0 仅有 `i32/i64/u32/u64/f32/f64`，缺少 `u8`、`i8`、`u16`、`i16`、`f16`（WebGPU/AI 半精度浮点）与 `u8_clamped`（Canvas/图像处理）。
- **语言优化建议**：
  - 将 `u8/i8/u16/i16/f16` 升级为一等标量类型（仍严守**零隐式转换**原则，防止 AI 生成歧义）。
  - **收益**：与 Web `TypedArray` 12 宽度、`W5` 字节流解析、WebGPU `f16` 缓冲区实现 **1:1 零拷贝内存布局对齐**，省去跨边界打包/解包与宽转换指令。

## 2. 引入零分配 `Result<T, E>` 与结构化错误传播 `?`（对应 `G04`, `G05`, `G09`）
- **现状痛点**：Vuro v1.0 仅有 `Option<T>`（无错误原因码），导致沙箱配额 OOM（`QuotaExceeded`）、`ExternalBufferLease` 被占用（`LeaseBusy`）、严格 RFC 8259 JSON 校验（`MaxDepthExceeded` / `LoneSurrogate`）只能退化成布尔值或 panic。
- **语言优化建议**：
  - 增加内置值类型 `Result<T, E>`（栈上 tagged union，零堆分配）和唯一标准传播符 `expr?`（无隐藏异常栈展开，零 C++ unwinding 表体积）。
  - **收益**：把 `G04` OOM 永不崩溃宿主和 `G09` 抗 DoS 解析直接写进函数签名，AI 静态补全错误处理零遗漏。

## 3. 新增 `AtomicSlice<T>` 隔离共享内存与普通切片（对应 `G05`, `G10`）
- **现状痛点**：Vuro v1.0 只有不可变 `Slice<T>` 和 `inout` 独占参数；面对 `SharedArrayBuffer` 或多线程共享页时，如果映射成普通可变引用就会触发数据竞争 UB。
- **语言优化建议**：
  - 引入与 `Slice<T>` / `inout` 类型不兼容的一等视图 `AtomicSlice<T>`，**语法上只允许 `.load(ord)` / `.store(ord)` / `.cas(...)` / `.wait()` / `.wake(n)`**，编译期彻底禁止对其创建非原子 `inout` 别名。
  - **收益**：从类型系统根治 `SharedArrayBuffer` UB（`G05`），同时直接兼容 Web Workers 和原生多核共享内存。

## 4. 细分 `effect(...)` 子维度：区分“纯计算无分配”与“可中断/配额受限”（对应 `G03`, `G04`）
- **现状痛点**：`effect(pure)` 目前允许内部对 `Table/Pool` 动态扩容，也允许无界 `while` 循环，导致编译器必须在所有循环里保守插桩 StackGuard 轮询检查。
- **语言优化建议**：
  - 在 `pure <= io <= async` 主格之上允许声明轻量静态属性：`effect(pure, noalloc)` 与 `for i in 0..n` 静态有界循环证明。
  - **收益**：
    1. `effect(pure, noalloc)` 函数可零开销内联进硬件中断/GPU kernel/紧循环，无需配额检查；
    2. 静态证明终止的有界 `for` 循环可**安全省略 StackGuard watchdog 轮询**，把安全代价从热循环降为 0。

## 5. 显式数值转换与溢出策略操作符，消灭 UB（对应 `G08`）
- **现状痛点**：当前 `/`、`<<`、`f64 -> i32` 容易在后端直出 `arith.fptosi` / 有符号除零 / `INT64_MIN / -1` 时触发 LLVM UB。
- **语言优化建议**：
  - 提供清晰、零歧义的显式转换/算术原语：`x.to_i32_wrap()`（JS `|0` 模 $2^{32}$ 全函数语义）、`x.to_i32_checked() -> Option<i32>`、`a.div_checked(b) -> Result<i64, MathErr>`、`a.shl_masked(b)`。
  - **收益**：既保持原生数值计算的零开销快路径，又让从 JS/TS/Web 迁过来的数值逻辑 100% 与 V8 比特等价且零 UB。

---

## 本阶段优先级排序（ROI）
1. **P0**：`u8/i16/f16` 原语 + `Result<T, E>`（直接影响 `PLT-009`、`CIO-005`、`MIG-004` 全部热插拔 API 设计）
2. **P0**：`AtomicSlice<T>`（编译期封死 `SharedArrayBuffer` 数据竞争）
3. **P1**：`effect(pure, noalloc)` + 有界循环免 watchdog 插桩（兼顾安全与峰值性能）
4. **P1**：显式全函数数值转换原语（消灭 `fptosi`/`INT_MIN/-1` UB）
