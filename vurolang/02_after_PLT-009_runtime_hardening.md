# Vuro 语言深度优化反思 #02 — 复盘 `PLT-009`（`platform/hardening/` 运行时安全加固）

> **实证基础**：`platform/hardening/`（3,347 LOC 零外部依赖 Rust + C11 ABI，覆盖 `G01–G11` 与 `G13` Wasm 扩页，macOS 22/22 + `sansha-249` Linux x86_64 23/23 全过，含 `/proc/self/maps` `---p`/`rw-p` 内核 VMA 实测）  
> **核心洞察**：很多在运行时靠原子计数、手写状态机和防御性校验才能补齐的 V8 安全缺口，如果直接上升为 **Vuro 语言的一等语法/类型约束**，不仅能消灭整类人为/AI 误用，还能把运行期检查静态消除为零开销。

---

## 1. 词法作用域借用 `lease(buf) |view| { ... }` 消除手动 Acquire/Release 泄漏（对应 `G05`, `G13`）
- **实测痛点**：在 `buffer_lease.rs` 中，任何零拷贝访问外部 `ArrayBuffer` / Wasm 线性内存前必须配对调用 `acquire_lease()` 与 `release_lease()`，一旦中间早返回忘记 release，`detach`/`resize`/`wasm_grow` 就会永久卡死在 `LeaseBusy`。
- **语言优化建议**：
  ```vuro
  lease(ext_buf) |view: Slice<f64>| {
      // 块内编译期保证 ext_buf 不可 detach/resize，退出块自动释放租约
      step_physics(view, dt);
  }
  ```
  - **收益**：纯 Vuro 代码内部由编译器静态保证无别名（**0 运行时计数开销**）；仅在跨越 N-API / Wasm FFI 边界时才由后端自动插入 `active_leases` 原子增减，AI 写代码不可能漏掉 `release`。

## 2. 将 `SharedBuf<T>` 与 `OwnedBuf<T>` 在类型层彻底劈开（对应 `G05`, `G10`）
- **实测痛点**：`buffer_lease.rs` 必须把 `SharedArrayBuffer` 单独存成 `Box<[AtomicU8]>` 并在运行期拒绝可变切片借用（`Err(SharedRequiresAtomic)`），否则 Rust/LLVM 会对多线程并发写入做非原子重排 UB。
- **语言优化建议**：
  - Vuro 区分 `Slice<T>`（单线程不可变）、`inout Table<T>`（独占可变）与 **`SharedSlice<T>`**（只暴露 `.atomic_load(ord)` / `.atomic_store(ord)` / `.cas(...)` / `.futex_wait()` / `.futex_wake(n)`）。
  - **收益**：把运行期 `SharedRequiresAtomic` 报错前移到**编译期类型错误**，既守住 MVS 无数据竞争承诺，又天然统一浏览器 `SharedArrayBuffer` 和原生多核共享页。

## 3. 效应驱动的 Safepoint 自动消除：`InterruptLevel × effect(...)`（对应 `G03`）
- **实测痛点**：`stack_guard.rs` 实现了与 V8 `StackGuard` 等价的单条比较指令快路径（`sp > active_limit`）和三级中断格 `TerminateOnly < NoHeapWrites < AnyEffect`。若所有循环都无脑插桩，紧 SIMD 循环会多出分支指令；若不插桩，恶意死循环会锁死宿主线程。
- **语言优化建议**：
  - 编译器根据函数 `effect(...)` 和循环归纳变量静态分级：
    1. 静态有界 `for i in 0..n` + `effect(pure, noalloc)` → **完全省略** StackGuard 轮询，保持 AVX-512 满速；
    2. 无界 `while` 或跨 FFI 回调 → 自动在回边按 `InterruptLevel` 插入单指令 `active_limit` 轮询；
    3. 递归函数入口 → 自动检查栈红区，防止栈溢出写穿 `PROT_NONE` 护栏。

## 4. 不可吞噬的 `!Terminate` 顶层控制效应（对应 `G06`）
- **实测痛点**：`stack_guard.rs` 专门需要 `TerminationState`（复刻 V8 `MustPropagateTerminationException`）和 3-bit `DisallowReentryScope`，防止内层错误捕获把宿主的超时强杀信号误吞掉。
- **语言优化建议**：
  - 在 Vuro 的错误模型里将**普通业务错误（`Result<T, E>`）**与**宿主终止信号（不可捕获的 `!Terminate` 效应）**彻底解耦：`match res` 和 `?` 永远只拦截 `Result::Err`，绝不拦截 `!Terminate`；终止展开期间只执行确定性 RAII / `Arena` 释放并禁止重入业务代码。
  - **收益**：根治多租户沙箱“被异常捕获吞掉超时强杀”的经典安全漏洞。

## 5. 带编译期深度上界的 `@max_depth(N)` 与带标签外部句柄 `Handle<T, Tag>`（对应 `G01`, `G02`, `G09`）
- **实测痛点**：
  - `json_sec.rs` 为了防万层嵌套栈溢出 DoS，不得不手写显式堆状态栈；
  - `tagged_handle.rs` 的 `TagRange` 校验在同构池里其实可编译期确定，仅在多态 FFI 槽位表才需运行期 tag 比较。
- **语言优化建议**：
  1. 允许解析器函数标注 `@max_depth(128)`，由编译器自动生成受限迭代状态机或显式深度计数器，AI 写递归解析器再也不会写出栈溢出 DoS；
  2. 将 `Handle<T>` 扩展为零开销带编译期标签 `Handle<T, const TAG: u16>`，单态热路径静态消去 tag 检查，跨沙箱/宿主 `zap()` 边界保留出带元数据校验。

---

## 本阶段优先级排序（ROI）
1. **P0**：词法 `lease(buf) |view| { ... }` + 不可捕获 `!Terminate`（彻底消灭 FFI 悬垂租约与终止吞噬漏洞）
2. **P0**：编译期 `SharedSlice<T>` 隔离非原子可变引用（零运行期检查成本根治 SAB UB）
3. **P1**：效应分级 StackGuard Safepoint 自动插桩/消除（兼顾多租户防死循环与 W4/W5 峰值 SIMD）
4. **P2**：`@max_depth(N)` 静态防栈溢出注解与编译期 `Handle<T, TAG>`
