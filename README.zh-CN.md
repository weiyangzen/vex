# VEX — `Vex` 语言 + `VexCore` 引擎

[English](README.md) · **简体中文** · [日本語](README.ja.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Lean 4: 65 Theorems · 0 sorry](https://img.shields.io/badge/Lean_4-65_Theorems_%C2%B7_0_sorry-2ea44f.svg)](formal/Proofs/VexModel.lean)
[![State Coverage: 100%](https://img.shields.io/badge/Lean_4_MBT-89%2F89_Reachable_(100%25)-2ea44f.svg)](verify/formal_mbt/mbt_coverage_receipt.json)
[![Zero External Crates](https://img.shields.io/badge/Rust_Deps-0_External_Crates-informational.svg)](platform/hardening/Cargo.toml)

> **一台 16 核 3D V-Cache + 双 RTX 3090 的工作站，不该把 90% 的时间花在等一个 1995 年的单线程动态对象图上。**

**VEX** 是一套协同设计的 **AI 原生、零 GC、纯静态语言（`Vex`）** 与 **解耦 MLIR-20 / LLVM-20 / GPU / Wasm 异构引擎（`VexCore`）**。我们没有选择在 JavaScript 动态堆上再叠一层 JIT，而是直接卸掉 1995 年动态脚本的历史包袱，把省下来的复杂度预算全部投入列式 SoA 内存、经 Lean 4 证明可并行的纯效应、有限位宽沙箱状态机，以及面向 Node.js、Bun 与浏览器的零拷贝热插拔桥接。

| 评估维度（对照 Node.js `v22.14.0` V8 实测） | 实测结果 | 口径与证据收据 |
| :--- | :---: | :--- |
| **原生 CPU 延迟**（6 项几何平均：`W1, W3–W6_pool`） | **`22.70x`** | 冷启动、I/O、SoA、SIMD、多核（[收据](verify/waves/wave2_receipt.json)） |
| **100 沙箱内存密度**（`W2` Linux PSS） | **`159.11x`**（`6.21 MiB` vs `987.71 MiB`） | `/proc/smaps_rollup` 实测 PSS（[收据](targets/cpu_io/edge_pack/w1_w2_w4_receipt_sansha249.json)） |
| **GPU 核卸载**（`W7`，RTX 3090 CUDA） | **`572.54x`** 核耗时（`0.146 ms` vs `83.46 ms`） | 仅计 GPU 核耗时，端到端耗时见下文（[收据](targets/parallel_gpu/gpu_offload/w7_receipt_sansha249.json)） |
| **Node.js / Bun 热插拔**（`vex-napi` `.node`） | **`8.00x–24.14x`**（Bun **`35.56x`**） | 零拷贝 Node-API v8，无需 `node-gyp`（[收据](targets/cpu_io/napi_plug/napi_receipt_sansha249.json)） |
| **浏览器 Wasm 场景树**（`vex-web`，1 万节点） | **`11.15x`** vs JS VDOM（Web == 原生 CRC32） | V8 Wasm 实测 + WebIDL/WIT 自动生成（[收据](targets/migrate/web_plug/web_plug_receipt_sansha249.json)） |
| **Lean 4 形式化证明与锁步模糊测试** | **`65`** 条公开定理 · **`89/89 (100%)`** 转移格 | `0 sorry`，ASan/UBSan/TSan 全过（[收据](verify/formal_mbt/mbt_coverage_receipt.json)） |

---

## `Vex` 代码长什么样

没有追踪式 GC，没有 Rust 的 `'a` 生命周期标注，也没有运行期隐藏类。每个函数在签名上显式声明效应，`Table<T>` 自动把结构体按 64 字节对齐的列式数组（SoA）排布，并直接降级为步进 MLIR/LLVM 循环：

```vex
module physics::integrator;

struct Body {
    x: f64, y: f64,
    vx: f64, vy: f64,
    mass: f64,
}

fn step_bodies(bodies: inout Table<Body>, dt: f64) -> f64
    effect(pure)
    pre(dt > 0.0)
    post(ke -> ke >= 0.0)
{
    bodies.where(b -> b.mass > 0.0).update(b -> {
        b.x += b.vx * dt;
        b.y += b.vy * dt;
    });
    return bodies
        .where(b -> b.mass > 0.0)
        .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .sum(v -> v);
}
```

撑起这套设计的四条底层契约：

1. **零语法糖的单一规范写法**：每种语法结构只有唯一标准形式，模块依赖严格无环（DAG），报错直接输出结构化 JSON `fix_hint`，支持多核并行编译（32 线程下 100 个模块、`100,828 LOC` 仅需 `1.05 s` Dev / `4.13 s` Release）。
2. **可变值语义（MVS）+ 分代句柄 `Pool<T>` / `Handle<T>`**：扁平 C-ABI 值结构体、显式 `inout` 独占检查、Perceus 就地复用，加上 32 位代际句柄（触达 `RETIRED_GEN = 0xFFFFFFFF` 永久退休，根治悬垂指针与 ABA 问题）。
3. **代数效应格（`pure <= io <= async`）**：Lean 4 定理 `VexFormal.pure_disjoint_commute` 从数学上证明不相交的 `effect(pure)` 操作在任意多线程调度下严格等价，安全打破 JS 的单线程枷锁。
4. **列式 `Table<T>` 管道去森林化（Deforestation）**：`.where` / `.update` / `.map` / `.sum` 链条在 `VexHIR` 中融合为单遍 SIMD 循环，零中间堆分配。

---

## 系统架构全景

```text
  .vx 源码 / .webidl 与 .wit 接口规格
                 │
                 ▼
  ┌──────────────────────────────┐   32 线程无环并行 Rust 前端（0 外部 crate）
  │  platform/frontend + spec    │   MVS 独占检查 · 代数效应格 · pre/post 契约
  └──────────────┬───────────────┘
                 ▼
  ┌──────────────────────────────┐   管道融合去森林化 · 自动 SoA · Perceus FBIP 复用
  │       platform/hir           │   纯计算依赖图 · 严格 IEEE-754 等价保证
  └──────────────┬───────────────┘
                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │                     解耦异构后端与热插拔桥接层                        │
  │  MLIR-20 / LLVM-20 (-O3, AVX-512, 跨 OS)     │  CUDA PTX / SPIR-V   │
  │  vex-napi（Node-API v8 .node，零 node-gyp）   │  vex-web（.wasm/.wgsl）│
  └──────────────┬──────────────────────────────────────────────────────┘
                 ▼
  ┌──────────────────────────────┐   VirtualCage (PROT_NONE) · 带标签句柄 · StackGuard
  │ platform/{pal,runtime_mem,   │   沙箱 OOM 配额 · ExternalBufferLease · 严格 JSON
  │          hardening}          │   公平 FutexQueue · 加盐 SipHash-1-3
  └──────────────┬───────────────┘
                 ▼
  ┌──────────────────────────────┐   Lean 4：VexFormal + VexModel（65 定理，0 sorry）
  │   formal/ + verify/          │   锁步 MBT（89/89 = 100% 格）· ASan/UBSan/TSan
  └──────────────────────────────┘
```

| 目录 | 职责定位 | 核心内容 |
| :--- | :--- | :--- |
| [platform/](platform/) | 语言与引擎共享底座 | `spec/`、`pal/`、`runtime_mem/`、`hardening/`、`frontend/`、`hir/`、`mlir_backend/` |
| [targets/cpu_io/](targets/cpu_io/) | CPU / I/O 与 Node/Bun 桥 | `io_runtime/`（`io_uring`/DST）、`codecs/`（SIMD JSON/BLAKE3）、`edge_pack/`、`ffi_wasm/`、`napi_plug/` |
| [targets/parallel_gpu/](targets/parallel_gpu/) | 多核并行与 GPU 卸载 | `multicore/`（M:N 工作窃取）、`simd_tiling/`、`gpu_offload/`（CUDA PTX / SPIR-V） |
| [targets/migrate/](targets/migrate/) | 迁移、跨 OS 分发与 Web 层 | `ts_to_vex/`、`diff_fuzz/`（60/60 等价）、`cross_dist/`（8 目标）、`web_plug/`（WebIDL/WIT + Wasm/WGSL） |
| [formal/](formal/) | Lean 4 证明与黄金预言机 | `VexFormal`（18 定理）、`VexModel`（47 定理）、`coverage_obligations.json`、`StackCert.lean` |
| [verify/](verify/) | 冻结基准与形式化 MBT | `W1–W8` 基准框架、`formal_mbt/`（100% Lean 引导覆盖 + Sanitizer）、`gates/`、`waves/` |
| [vexlang/](vexlang/) | 语言演进反思档案 | 7 篇工程反思报告 + 总索引，沉淀 `Vex v1.1 -> v2.0` 路线图 |

仓库总计 **64,426 行核心代码**（Rust / C11 / Lean 4 / MLIR / JS+Wasm / WebIDL+WIT）——**零外部 crates.io 依赖**、**零 npm 包**、**零 `node-gyp`**。

---

## 实测基准：原生全谱系、Node/Bun 热插拔与浏览器 Wasm

所有计时对比均在 **AMD Ryzen 9 9950X3D2**（16 核 32 线程，192 MiB L3 3D V-Cache，AVX-512）+ **2× NVIDIA RTX 3090** 上完成，遵循冻结的 [docs/oracle_contract.md](docs/oracle_contract.md)，采用成对 **`ABBA/BAAB`** 实验（`N = 7` 有效对、丢弃预热、95% Bootstrap 置信区间），对照固定版本的 **Node.js `v22.14.0`（V8）** 与 **Bun `1.3.14`（JSC）**。以下每张表均明确标出统计口径（`mean` / `median`）与实际执行的代码路径，清晰区分 `.vx` 端到端编译产物与手写运行时/桥接原型。

### 1. 原生 `VexCore` 8 项全谱系基准（`W1–W8`）

| 基准项 | V8（`Node v22.14.0`，均值） | `VexCore`（均值） | 几何平均加速比（95% CI） | 代码路径与实测口径说明 |
| :--- | ---: | ---: | :---: | :--- |
| **`W1`** 冷启动（`200` 次拉起） | `2,288.4 ms`（`11.44 ms/次`） | `62.5 ms`（`0.313 ms/次`） | **`36.59x`** `[36.01x, 37.18x]` | 死码剥离 AOT 原生二进制（`edge_pack` 原型） |
| **`W2`** 100 沙箱内存（`PSS`） | `987.71 MiB`（`1,011,419 KiB`） | `6.21 MiB`（`6,357 KiB`） | **`159.11x`** `[158.88x, 159.35x]` | 100 个并发沙箱 `/proc/smaps_rollup` 实测 PSS（推算 1,000 实例：`9,876 MiB` vs `61.95 MiB`） |
| **`W3`** 零拷贝 HTTP/JSON I/O | `49.75 ms` | `3.63 ms` | **`13.72x`** `[12.91x, 14.58x]` | 模式特化 Rust SIMD 编解码 + `io_uring` |
| **`W4`** ECS / SoA 物理计算 | `157.50 ms` | `3.42 ms` | **`46.18x`** `[42.92x, 49.69x]` | `.vx` -> `VexHIR` -> MLIR-20/LLVM-20 AOT 二进制 |
| **`W5`** UTF-8 + BLAKE3 吞吐扫描 | `1,063.34 ms` | `26.23 ms` | **`40.57x`** `[39.07x, 42.13x]` | AVX-512 向量扫描管线（`codecs` Rust/SIMD） |
| **`W6`** 多核图遍历（vs V8 单线程） | `154.42 ms` | `8.01 ms` | **`19.28x`** `[18.57x, 20.03x]` | M:N 工作窃取运行时；触及 96 MiB L3 屋顶线 87%（[L-001](canon/lessons.tsv)） |
| **`W6_pool`** 多核（vs `worker_threads`） | `63.75 ms` | `8.46 ms` | **`7.54x`** `[6.94x, 8.20x]` | 零 Isolate 隔离拷贝、零 STW 停顿 |
| **`W7`** GPU 核卸载（RTX 3090） | `83.46 ms` | `0.146 ms`（核耗时） | **`572.54x`** `[566.66x, 578.47x]` | `nvcc` 编译 CUDA 原型（`w7_cuda.cu`），仅计核耗时（含 CUDA 上下文初始化的进程 `wall_ms`：`191.7 ms` vs Node `178.3 ms`）；另有 `saxpy_kernel.vx` 独立验证 `MLIR-20 -> PTX` 降级 |
| **`W8`** 10 万行自编译（`100,828 LOC`） | — | Dev `1.05 s` / Rel `4.13 s` | **PASS**（上界 `1.31 s` / `4.48 s`） | `vex` 前端/HIR/MLIR 发射器（100 模块、5,800 函数、32 线程） |

- **6 项 CPU 延迟几何平均（`W1, W3, W4, W5, W6, W6_pool`）**：**`22.70x`** vs Node.js v22*（含 `W2` 内存比与 `W7` GPU 核的 8 项综合几何平均为 `43.34x`）*。
- **V8 差错对照**（`targets/migrate/diff_fuzz/`）：**60/60** 零偏差通过（中位加速 `12.28x`，SoA 管道几何平均 `41.40x`）。

### 2. Node.js / Bun 零拷贝热插拔（`vex-napi`）

由手写调优的 C11 AVX-512 内核（`targets/cpu_io/napi_plug/src/kernels.c`）链接 Rust `libvex_hardening.a` 直接编译为 `vex_addon.node`（零 `node-gyp`、零外部 N-API 头文件），在宿主进程内零拷贝读写 V8/JSC `TypedArray` 底层内存：

| 工作负载 | Node v22 纯 JS（中位数） | `vex-napi`（中位数） | Node v22 几何平均（95% CI） | Bun 1.3.14 几何平均 | 等价性与吞吐 |
| :--- | ---: | ---: | :---: | :---: | :--- |
| **`W4_napi`**（65,536 刚体 × 50 步） | `10.18 ms` | `1.27 ms` | **`8.00x`** `[7.99x, 8.01x]` | **`7.91x`** | `Object.is` 比特级等价，打满 8-lane AVX-512 |
| **`W5_napi`**（16 MiB UTF-8 + SipHash-1-3） | `185.18 ms` | `7.88 ms` | **`24.14x`** `[23.40x, 24.90x]` | **`35.56x`** | Node `2,030.5 MiB/s` / Bun `1,957.6 MiB/s` |
| **`W3_json_napi`**（400 批有效 + 10 个 DoS 包） | `12.56 ms` | `4.89 ms` | **`2.59x`** `[2.57x, 2.61x]` | **`2.40x`** | 严格 RFC 8259 校验（`1,365 MiB/s`）；**比 V8 `JSON.parse` 快 `3.06x`**（注：前者为纯语法与抗万层 DoS 校验，后者包含构建完整 JS 对象树） |

### 3. 浏览器与未来自研浏览器 Web 层（`vex-web`）

零外部依赖的 Rust Wasm32 发射器原型（`targets/migrate/web_plug/src/wasm_emit.rs`）直出 `1,480` 字节死码剥离 `.wasm`（内嵌 `211` 字节自定义 `name` 符号段供 DevTools 采样）+ `.wgsl` WebGPU 计算着色器 + 零 GC 响应式 `Signal<T>` / SoA 场景树：

| 工作负载（Node v22 V8 Wasm 实测） | JS 基线（中位数 / 均值） | `vex-web` `.wasm`（中位数 / 均值） | 几何平均加速比（95% CI） | 原生等价性 |
| :--- | ---: | ---: | :---: | :--- |
| **`reactive_scene_tick`**（1 万节点 × 200 帧，vs JS 对象/VDOM） | `29.66 ms` / `29.63 ms` | `2.65 ms` / `2.66 ms` | **`11.15x`** `[10.84x, 11.46x]` | 与 `--target native` C-ABI 达成 `CRC32` 比特级一致 |
| **`reactive_scene_tick`**（vs 手写 JS TypedArray SoA） | `5.01 ms` / `5.36 ms` | `2.65 ms` / `2.66 ms` | **`2.00x`** `[1.82x, 2.21x]` | 响应式刷新过程 0 次堆分配 |
| **`step_bodies_soa`**（10 万刚体 × 20 步，vs JS AoS / SoA） | `6.74 ms`（`8.14 ms`）/ `7.44 ms`（`7.96 ms`） | `4.51 ms`（`4.54 ms`） | **`1.73x`** / **`1.74x`** | `0` ULP；注：JS AoS 前两对含早期 JIT 预热抖动 |

---

## 跑分容易刷，真正难的是把 V8 里的隐蔽深坑全部封死

跑分只是表层，成熟引擎真正的护城河是**藏在源码深处的非 API 安全与状态机不变量**。我们对固定版本 `v8/v8@b280bda3` 的 **16 个核心源码文件进行了 1:1 逐行审计**（600+ 条可溯源 `path:line` 引用，详见 [docs/learn/v8_gap_matrix.md](docs/learn/v8_gap_matrix.md)），识别并封堵了 **13 组真实缺口（`G01–G13`）**：

- **内存与沙箱安全**：放弃 `user_addr - 64` 内联头（防租户下溢篡改），改用出带元数据表 + `PROT_NONE` 前后护栏页（`VirtualCage`）；有限 `u32` 句柄触顶 `RETIRED_GEN = 0xFFFFFFFF` 永久退休并附带运行时 `TagRange` + 宿主 `zap()` 吊销；按沙箱软硬 OOM 配额返回结构化错误并支持确定性 OOM 故障注入，避免 panic 拖垮宿主。
- **执行中断与缓冲边界**：无锁 `VexStackGuard` 三级中断格（`TerminateOnly < NoHeapWrites < AnyEffect`）+ 不可被内层 `TryFrame` 吞噬的终止传播；`ExternalBufferLease` 在租约未释放时拒绝 `detach`/`resize`/`WasmMemory.grow`，并对 `SharedArrayBuffer` 强制原子访问（禁止非原子 `&mut` 数据竞争 UB）。
- **数值、解析、并发与哈希**：零 UB 全函数 `DoubleToInt32`（模 $2^{32}$）、穷举 65,536 个位模式验证的 `f64_to_f16`（向偶数舍入）、`INT64_MIN / -1` 陷阱保护；迭代式有界深度 RFC 8259 JSON 校验器拦截 10,000 层嵌套栈溢出 DoS 与孤立 UTF-16 代理项；按精确地址排队的公平 `FutexQueue` 消除哈希桶冲突丢唤醒；进程随机加盐 SipHash-1-3（`kZeroHash = 27`）防御哈希碰撞 DoS。

全部 5 大核心状态机（`PoolU32`、`PerceusI32`、`IoReactor`、`SandboxLease`、`VexCoreSem`）均已在 **Lean 4** 中形式化建模并完成证明：

- **65 条公理纯净公开定理**（`VexFormal` 18 条 + `VexModel` 47 条），**0 `sorry`**、**0 自定义 `axiom`**、**0 `native_decide`**，经 `leanchecker` 内核校验。
- 由证明通过的 Lean 4 可执行预言机 `vex_model_oracle` 直接导出 **116 个覆盖义务格**：**89 个可达** + **27 个数学证明永不可达**。
- **Lean 4 引导的锁步模糊测试**：驱动编译后的 Lean 4 预言机与真实 Rust/C 实现锁步执行 `12,763` 步（5 组种子共 `63,890` 步），**0 偏差**，达成 **`89/89（100.0%）` 可达转移格全覆盖**、**`0/27` 不可达格触发**、DDMIN 自动收缩（`65 步 -> 4 步`）、**45/45** 三路比特等价（`Lean 4 == MLIR-20 原生 ELF == Node v22 V8 JS/Wasm`），以及 Linux x86_64 下 **ASan/LSan/UBSan + 4 线程 TSan 全 PASS***（注：测试工具链未安装 Miri，收据中如实标注为 `not_installed_in_toolchain`）*。
- **实机捉到的真 Bug**：在 Bun 1.3.14 实测中直接抓出了 JavaScriptCore N-API `FastTypedArray` 物化前返回悬空旧指针的真实陷阱（已通过指针包含重定址修复）；锁步 MBT 同步照出了 5 处规范与实现的细微边界裂缝（Perceus 30 位 sticky 保护带、零长租约、`zap()` 延迟代际自增、DMA 投毒位图及 C11 UBSan 在 `w == 1` 时的无符号回绕）。

---

## 诚实边界、当前成熟度与三层插拔定位

### 当前成熟度矩阵

| 层级 | 今日已可运行的能力 | 代码位置 | `v1.1 -> v2.0` 语言演进规划（[vexlang/](vexlang/README.md)） |
| :--- | :--- | :--- | :--- |
| **`.vx` 语言（`v1.0`）** | `i32/i64/u32/u64/f32/f64/bool/str`、C-ABI `struct`、`Table<T>` 管道、`Pool<T>/Handle<T>`、`Option<T>`、`effect(pure\|io\|async)`、`pre/post` -> MLIR-20/LLVM-20 | `platform/{spec,frontend,hir,mlir_backend}/` | `u8/i16/f16`、`Result<T, E>` + `?`、`SharedSlice<T>`、`lease(buf)`、`extern webidl/wit`、`@export(napi\|web)`、`signal/derived`、`@shader` |
| **运行时与安全加固** | 零外部依赖 Rust + C11 ABI（`VirtualCage`、`TaggedHandle`、`VexStackGuard`、`SandboxQuota`、`ExternalBufferLease`、全函数数值、严格 JSON、`FutexQueue`、SipHash-1-3） | `platform/{pal,runtime_mem,hardening}/` | 将加固原语直接接入 `.vx` 编译器代码生成 |
| **热插拔与 Web 桥** | 可运行的 `vex-napi` `.node` 插件（C11+Rust）+ `vex-web` Wasm/WGSL 打包器 + WebIDL/WIT 四端代码生成（3 份示范规格） | `targets/cpu_io/napi_plug/`、`targets/migrate/web_plug/` | 直接由 `.vx` 源码注解直出 `.node` / `.wasm` / `.wgsl` |

### 三层稳定插拔边界

| 插拔层级 | 稳定插拔边界 | `libv8.so` 还在吗？ | 最适合的场景 |
| :--- | :--- | :---: | :--- |
| **第 1 层：服务端 / 桌面热插拔（`vex-napi`）** | 官方 Node-API v8（`.node`） | 在（继续跑 Express / npm 外围胶水） | 接入存量 Node / Bun / Electron 服务，替换占 10–20% 代码却吃掉 80–95% CPU 的核心模块 |
| **第 2 层：现役浏览器热插拔（`vex-web`）** | Wasm32 线性内存 + WebGPU `.wgsl` + `.mjs`/`.d.ts` | 在（继续跑 Blink DOM 与浏览器外壳） | 重交互前端应用（编辑器、地图、3D、本地 AI、万级节点响应式面板），把计算与布局彻底移出主线程 |
| **第 3 层：原生全替代 / 未来自研浏览器（`VexCore`）** | 整进程 / 原生 `NativeVTable` C-ABI 宿主边界 | **彻底移除，零 `libv8.so`** | 独立高性能服务、边缘 FaaS 沙箱、CLI 工具，或未来原生 VEX 浏览器 |

**先替你回答三个最尖锐的问题：**

- **能把 `libvex.so` 改名成 `libv8.so` 直接塞进 Chrome 或 Node 吗？**
  **不能。** `libv8.so` 暴露的是强耦合于 V8 内部对象头布局与 1995 动态 JS 语义的私有 C++ ABI（`v8.h` / Oilpan GC）。去复刻 `v8.h` 就必须把追踪式 GC 和单线程包袱全部背回来。VEX 选择插在更高一层稳定边界上：**N-API**、**Wasm + WebGPU**，或**原生整进程 / `NativeVTable`**。
- **那 3,000+ 个浏览器 Web API 你们都重写完了吗？**
  **没有。** HTML5 解析、CSS 排版、Blink DOM、HarfBuzz、Skia、WebRTC、音视频解码等 1,500 万行浏览器壳子明确外包给现役宿主浏览器（或未来自研浏览器对接的专业底层内核）。我们现在交付的是 **声明式 `WebIDL / WIT -> VEX` 自动化绑定流水线**（[bindgen.rs](targets/migrate/web_plug/src/bindgen.rs)，已用 `dom_scene.webidl`、`fetch_streams.webidl`、`webgpu_compute.wit` 共 3 份规格 28 个方法跑通），每份规格 `< 0.08 ms` 即可同步吐出带类型 `.vx`、浏览器 `.mjs/.d.ts`、C11 `-Werror` 原生 `NativeVTable` 头与零 `sorry` Lean 4 契约。
- **能解决 JS 单线程巨坑吗？老 JS 迁过来难不难？**
  **单线程问题从根上解决了**：纯效应 SoA 多核并行实机比 Node 单线程快 `19.28x`、比 Node `worker_threads` 快 `7.54x`，且通过 TSan 零数据竞争验证。**老代码迁移分档处理**：计算密集的严格 TypeScript 模块可经 `targets/migrate/ts_to_vex/` + 60/60 差错对照高效迁移；依赖 `eval`/`Proxy`/原型链黑魔法的祖传动态 JS 明确不迁，继续留给 V8 兜底即可。

---

## 快速上手与可复现验证

以下每条命令均完全自包含（零外部 crates.io 下载、零 npm 包、零私有脚本）。环境要求：**Rust**（`cargo`）、**C11 编译器**（`cc` / `clang`）、**Node.js `v22+`**；如需本地复验形式化证明另需 **Lean 4**（`elan`，`v4.34.0`）。

```bash
git clone https://github.com/weiyangzen/vex.git
cd vex

# 1. 用 VEX 编译器前端 + VexHIR 将真实的 .vx 源码编译为带类型 MLIR-20
cargo build --manifest-path platform/mlir_backend/Cargo.toml --release --bin vex
./platform/mlir_backend/target/release/vex emit-mlir platform/mlir_backend/examples/w4_kernel.vx -o /tmp/w4.mlir
head -n 25 /tmp/w4.mlir

# 2. 编译并运行零依赖运行时安全加固套件（Rust 单元测试 + 对抗测试 + C11 -Werror ABI 冒烟）
cargo build --manifest-path platform/hardening/Cargo.toml --release
cargo test  --manifest-path platform/hardening/Cargo.toml --release
cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -Iplatform/hardening/include platform/hardening/tests/c_abi_smoke.c \
  platform/hardening/target/release/libvex_hardening.a -lpthread -ldl -lm -o /tmp/c_abi_smoke
/tmp/c_abi_smoke

# 3. 编译并在本地 Node.js 中实机测试零拷贝 Node-API v8 插件（无需 node-gyp）
node targets/cpu_io/napi_plug/tools/vex-napi.mjs build
node targets/cpu_io/napi_plug/tests/napi_test.mjs

# 4. 编译并实机验证 vex-web（WebIDL/WIT 代码生成 + 死码剥离 Wasm/WGSL + V8 Wasm == 原生 CRC32 等价）
cargo build --manifest-path targets/migrate/web_plug/Cargo.toml --release --bin vex-web
cargo test  --manifest-path targets/migrate/web_plug/Cargo.toml --release
./targets/migrate/web_plug/target/release/vex-web bundle --out-dir /tmp/vex_web_dist
./targets/migrate/web_plug/target/release/vex-web bindgen --all-specs targets/migrate/web_plug/specs --out-dir /tmp/vex_web_bindgen
node targets/migrate/web_plug/tests/web_plug_test.mjs --verify \
  --dist /tmp/vex_web_dist --bindgen-dir /tmp/vex_web_bindgen \
  --vex-web-bin ./targets/migrate/web_plug/target/release/vex-web

# 5. 独立复验全部 65 条 Lean 4 形式化内核定理（需 elan / Lean v4.34.0）
(cd formal && lake build && lake env leanchecker VexFormal && lake env leanchecker VexModel)
```

---

## 语言演进路线（`vexlang/`）与工程治理

在开发与验证 VexCore 的全过程中，我们将每一阶段从底层安全与性能中反推出的 **Vex 语言自身升级建议** 整理成了 7 篇反思报告 + 1 份总索引，统一归档于 **[vexlang/](vexlang/README.md)**：

- **[总纲路线图（`v1.1 -> v2.0`）](vexlang/06_after_M-005_wave3_synthesis.md)** —— 汇总出最高 ROI 的 Top-10 语言级演进：
  - **Sprint A（`v1.1`）**：补齐 12 宽度原语（`u8/i8/u16/i16/f16/u8_clamped`）、零堆分配 `Result<T, E>` + `?`、减法右移无溢出切片边界范式、零 `errno` + `no_fma` 跨引擎比特等价、统一 30 位 Perceus Sticky 保护带。
  - **Sprint B（`v1.2`）**：一等 `extern host fn`、`extern webidl/wit`、`@export(napi | web)` 自动生成 JSC/V8 指针重定址守卫与 O(k²) `noalias` 守卫、词法 `lease(buf)`、`SharedSlice<T>`、不可捕获 `!Terminate` 效应，以及基于 `effect(pure)` 自动外提消除 Safepoint / `memory.grow` 检查。
  - **Sprint C（`v2.0`）**：声明式 `signal` / `derived` 直降扁平 CSR 脏位图、统一异构 `@shader(workgroup = N)`（WGSL + PTX + SPIR-V）、`monotonic enum` 与自动对接 Lean 4 覆盖义务的 `spec machine` 语法块。
- **工程治理**：本仓库的 5 份架构蓝图（`docs/00_Master_Blueprint.md` .. `docs/04_Leaf_Migrate_Blueprint.md`）、边界隔离与实测收据（`verify/waves/wave2_receipt.json`、`verify/waves/wave3_receipt.json`）均附带 Lean 4 治理证书 [formal/StackCert.lean](formal/StackCert.lean)。

## 许可证

本项目基于 [Apache License, Version 2.0](LICENSE) 开源。
