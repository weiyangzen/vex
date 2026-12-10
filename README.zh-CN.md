# VURO — `Vuro` 语言 + `VuroCore` 引擎

> ### **Verify Upfront, Run Optimally.** — 前置验证，极致运行。
> 官方网站：**[vurolang.com](https://vurolang.com)**

[English](README.md) · **简体中文** · [日本語](README.ja.md)

[![Website: vurolang.com](https://img.shields.io/badge/Website-vurolang.com-0969da.svg)](https://vurolang.com)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Lean 4: 102 Theorems · 0 sorry](https://img.shields.io/badge/Lean_4-102_Theorems_%C2%B7_0_sorry-2ea44f.svg)](formal/Proofs/VuroHirTV.lean)
[![VuroHIR TV: 19/19 Certified](https://img.shields.io/badge/VuroHIR_TV-19%2F19_Certified-2ea44f.svg)](verify/waves/wave4_receipt.json)
[![State Coverage: 100%](https://img.shields.io/badge/Lean_4_MBT-89%2F89_Reachable_(100%25)-2ea44f.svg)](verify/formal_mbt/mbt_coverage_receipt.json)
[![Zero External Crates](https://img.shields.io/badge/Rust_Deps-0_External_Crates-informational.svg)](verify/waves/wave4_receipt.json)

> **一台 16 核 3D V-Cache + 双 RTX 3090 的工作站，不该把 90% 的时间花在等一个 1995 年的单线程动态对象图上。**

**VURO** 是一套协同设计的 **编译器友好、AI 原生、零 GC、纯静态语言（`Vuro v1.2`）** 与 **解耦三后端执行引擎（`VuroCore`）**。我们没有在 JavaScript 动态堆上再叠一层 JIT，而是彻底卸下 1995 年动态脚本的历史包袱，让**同一份 `.vuro` 源码作为全栈唯一真相源**，经 Lean 4 翻译验证（Translation Validation）的 `VuroHIR` 直出四大生产目标：

- **零 LLVM C11 原生极速路径（`< 0.1 s` 冷跑 `vuro run`）**：仅需系统 `cc`，开箱即跑；
- **零拷贝 Node.js / Bun `.node` 插件与多租户 HTTP 边缘沙箱**（`@export(napi | faas)`，零 `node-gyp`）；
- **直出 CUDA PTX（`sm_86`）、WebGPU `.wgsl` 与二进制 SPIR-V**（`@shader(workgroup = N)`，零 `nvcc` / 零 `.cu`）；
- **纯 Rust 零 LLVM WebAssembly（`.wasm` + `.mjs`/`.d.ts`）**：浏览器 V8 Wasm 与原生 C11 达成 `CRC32` 比特级一致。

| 评估维度（对照 Node.js `v22.14.0` V8 与独立门禁） | 实测结果 | 口径与证据收据 |
| :--- | :---: | :--- |
| **零 LLVM 本地直跑**（`vuro run`，C11 兜底后端） | Linux **`45.6 ms`** / Mac **`86.6 ms`** 冷跑（热跑 `6.0 ms`） | `PLT-012` 门禁代表性实测（`< 300 ms` 预算），无需 LLVM-20（[门禁](verify/gates/PLT-012.sh)） |
| **`.vuro` 直编 Node/Bun 热插拔**（`@export(napi)` `.node`） | Node **`7.85x–17.87x`** · Bun **`27.66x`** | 100% `.vuro` 编译（Wave 4 退役 `kernels.c`），9/9 安全等价（[收据](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **多租户边缘沙箱**（`vuro-edge-serve` HTTP Runner） | **`2.28 MiB`** / 100 租户 · **`3/3`** 恶意攻击隔离 | Linux `/proc/smaps_rollup` PSS（`23.38 KiB/租户`）（[收据](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`.vuro @shader` GPU 卸载**（RTX 3090 直出 PTX） | **`697.09x`** 核耗时（`0.120 ms` vs `83.89 ms`） | 100% `.vuro -> PTX`（零 `nvcc`/`.cu`），`argmax` 精确一致（[收据](targets/parallel_gpu/shader_dogfood/gpu004_receipt_sansha249.json)） |
| **`.vuro` -> 纯 Rust Wasm32**（1 万节点交互 Demo） | **`5.54x`** vs JS VDOM · **`7,005 B`** `.wasm` | 5 端比特级 `CRC32 0xcdd752c7`（macOS/Linux Wasm == C11 == JS）（[收据](targets/migrate/web_demo/mig005_receipt_sansha249.json)） |
| **原生 CPU 全谱系基线**（`W1, W3–W6_pool` 6 项几何平均） | **`22.70x`** · `W2` 100 沙箱 PSS **`159.11x`** | 全谱系原生套件 + `100,828 LOC` `1.05 s` 自编译（[收据](verify/waves/wave2_receipt.json)） |
| **Lean 4 证明、`VuroHIR` TV 与锁步 MBT** | **`102`** 条定理 · **`19/19`** 实时 TV · **`89/89 (100%)`** MBT | `0 sorry`、`0` 自定义公理、ASan/UBSan/TSan 全过（[收据](verify/waves/wave4_receipt.json)） |

---

## `Vuro v1.2` 代码长什么样

没有追踪式 GC，没有 Rust 的 `'a` 生命周期谜题，也没有运行期隐藏类。每个函数在签名上明示效应与导出边界，`Table<T>` 自动把结构体按 64 字节对齐的列式数组（SoA）排布，并由 `VuroHIR` 融合为单遍循环——代码生成前先经 Lean 4 翻译验证放行：

```vuro
module vuro::w4_bodies;

struct Body {
    x: f64, y: f64,
    vx: f64, vy: f64,
    mass: f64, dt_inv_m: f64,
}

@export(napi, batch)
fn step_bodies_vuro(bodies: inout Table<Body>, dt: f64, steps: i64) -> Result<f64, i32>
    effect(pure)
    pre(dt > 0.0)
{
    let checked_steps: i64 = div_checked(steps, 1i64)?;
    if checked_steps > 0i64 {
        bodies.where(b -> b.mass > 0.0).update(b -> {
            b.dt_inv_m = dt / b.mass;
        });
        for _s in 0i64..checked_steps {
            bodies.update(b -> {
                let r2: f64 = (b.x * b.x + b.y * b.y) + 1.0;
                let inv_r: f64 = 1.0 / sqrt_pure(r2);
                let coeff: f64 = (-16.0 * inv_r * inv_r * inv_r - 0.0625) * b.dt_inv_m;
                b.vx = (b.vx + b.x * coeff) * 0.99609375;
                b.vy = (b.vy + (b.y * coeff - 9.8125 * dt)) * 0.99609375;
                b.x = b.x + b.vx * dt;
                b.y = b.y + b.vy * dt;
            });
        }
    }
    return ok(bodies.where(b -> b.mass > 0.0)
        .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .sum(v -> v));
}
```

四条协同设计的底层契约，让 `Vuro` 同时做到**编译器友好**与**AI 友好**：

1. **零语法糖单一规范 + 结构化修复提示**：每种语法结构只有唯一标准形式，12 种显式定宽标量（`u8..f64`、`f16`、`u8_clamped`）彻底禁止隐式转换（`VURO3101`），模块依赖严格无环（32 线程下 100 模块、`100,828 LOC` 仅需 `1.05 s` Dev / `4.13 s` Release），并配套 JSON `fix_hint` 与轻量 `vuro-lsp-lite` 快速修复。
2. **可变值语义（MVS）+ 词法 `lease` + 分代句柄**：扁平 C-ABI 值结构体、显式 `inout` 独占检查与自动 $O(k^2)$ `noalias` 守卫，以及零堆分配 `Result<T, E>` + `?` 与不可捕获 `!Terminate`。词法 `lease(buf)` 在借用期间禁止 `detach`/`resize`/`memory.grow`，并配合统一 30 位 Perceus sticky 复用（`RC_STICKY = -0x4000_0000`）与触顶 `RETIRED_GEN = 0xFFFFFFFF` 永久退休的 32 位分代句柄。
3. **代数效应格（`pure <= io <= async`）**：Lean 4 定理 `VuroFormal.pure_disjoint_commute` 证明不相交的 `effect(pure)` 在任意多线程调度下严格可交换，安全打破 JS 单线程枷锁（`SharedSlice<T>` 强制纯原子访问）。
4. **列式 `Table<T>` 去森林化 + 静态 CSR 响应式 + `@shader`**：`.where` / `.update` / `.map` / `.sum` 链条融合为单遍无临时分配循环；`signal` / `derived` 编译期降级为静态 CSR `u64` 脏位图；`@shader(workgroup = N)` 从同一份 `.vuro` 源码同步直出 CUDA PTX、WGSL 与 SPIR-V。

---

## 系统架构全景

```text
  .vuro v1.2 源码（14 个真实 .vuro 程序，1,004 LOC）/ .webidl 与 .wit 接口规格
                 │
                 ▼
  ┌─────────────────────────────────┐  零外部依赖无环并行 Rust 前端 + vuro-lsp-lite
  │ platform/{spec,frontend,vuro_v12,│  12 标量 · MVS · Result+? · lease · SharedSlice
  │          lsp_lite}              │  @export · @shader · signal/derived CSR · fix_hint
  └──────────────┬──────────────────┘
                 ▼
  ┌─────────────────────────────────┐  去森林化 · 自动 SoA (64B) · 30 位 Perceus
  │  platform/hir + VuroHIR v1.2     │══▶ formal/ vuro_hir_tv（Lean 4 翻译验证：
  └──────────────┬──────────────────┘    37 条定理，代码生成前 19/19 实时 TV_PASS）
                 ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                       三后端零门槛协同执行脊梁                          │
  │  1. 零依赖快路径：VuroHIR -> ISO C11 (<0.1s vuro run, 0 LLVM, napi/faas)  │
  │  2. 纯 Rust Web： VuroHIR -> Wasm32 + .mjs/.d.ts + .wgsl（零 LLVM）      │
  │  3. 满血涡轮档：  MLIR-20 / LLVM-20 (-O3, AVX-512) · 直出 PTX / SPIR-V  │
  └──────────────┬──────────────────────────────────────────────────────────┘
                 ▼
  ┌─────────────────────────────────┐  VirtualCage (PROT_NONE) · 带标签句柄 · StackGuard
  │ platform/{pal,runtime_mem,      │  沙箱 OOM 配额 · ExternalBufferLease · 严格 JSON
  │          hardening}             │  公平 FutexQueue · 加盐 SipHash-1-3
  └──────────────┬──────────────────┘
                 ▼
  ┌─────────────────────────────────┐  Lean 4：VuroFormal(18) + VuroModel(47) + VuroHirTV(37)
  │   formal/ + verify/             │  = 102 定理（0 sorry）· MBT 89/89 (100%) · TSan
  └─────────────────────────────────┘
```

| 目录 | 职责定位 | 核心内容 |
| :--- | :--- | :--- |
| [platform/](platform/) | 语言、三后端核心与 LSP | `spec/`、`pal/`、`runtime_mem/`、`hardening/`、`frontend/`、`hir/`、`mlir_backend/`、`vuro_v12/`、`c11_backend/`（`vuro` CLI）、`lsp_lite/`（`vuro-lsp-lite`） |
| [targets/cpu_io/](targets/cpu_io/) | CPU / I/O、N-API 与边缘运行时 | `io_runtime/`、`codecs/`、`edge_pack/`、`ffi_wasm/`、`napi_plug/`（`vuro_src/*.vuro`）、`edge_runner/`（`vuro-edge-serve`） |
| [targets/parallel_gpu/](targets/parallel_gpu/) | 多核并行与 `.vuro @shader` GPU | `multicore/`（M:N 工作窃取）、`simd_tiling/`、`gpu_offload/`、`shader_dogfood/`（`.vuro -> PTX/WGSL/SPIR-V`，零 `.cu`） |
| [targets/migrate/](targets/migrate/) | 迁移、跨 OS 分发与纯 Rust Web | `ts_to_vuro/`、`diff_fuzz/`（60/60 等价）、`cross_dist/`（8 目标）、`web_plug/`、`wasm_backend/`（`vuro-wasm`）、`web_demo/`（`scene_grid.vuro` + `index.html`） |
| [formal/](formal/) | Lean 4 证明与翻译验证器 | `VuroFormal`（18）、`VuroModel`（47）、`VuroHirTV`（37）= **102 条定理**，`vuro_model_oracle`、`vuro_hir_tv`、`StackCert.lean`（34/34） |
| [verify/](verify/) | 冻结基准、形式化 MBT 与封板 | `W1–W8` 基准框架、`formal_mbt/`（100% Lean 引导覆盖）、`gates/`（34 项门禁）、`waves/wave{2,3,4}_receipt.json` |
| [vurolang/](vurolang/) | 战略宪法与演进档案 | [ARCHITECTURE_CONSTITUTION.md](vurolang/ARCHITECTURE_CONSTITUTION.md) + 7 篇反思报告 + `v1.1 -> v2.0` 路线图 |

仓库总计 **`83,126 行核心代码`**（`platform: 25,807` · `formal: 6,953` · `targets: 39,925` · `verify: 10,441`），覆盖 **`24` 个 Cargo 清单**——**零外部 crates.io 依赖**、**零 npm 包**、**零 `node-gyp`**。

---

## 实测基准：`.vuro` 单源全栈自举与原生全谱系

所有对照固定版本 **Node.js `v22.14.0`（V8）** 与 **Bun `1.3.14`（JSC）** 的基准对比均在 **AMD Ryzen 9 9950X3D2**（16 核 32 线程，192 MiB L3 3D V-Cache，AVX-512）+ **2× NVIDIA RTX 3090** 上完成，遵循冻结的 [docs/oracle_contract.md](docs/oracle_contract.md)，采用 `flock` 互斥串行化的成对 **`ABBA/BAAB`** 实验（`N = 7` 有效对、丢弃预热、95% 置信区间）。

### 1. Wave 4 `.vuro` 单一真相源全栈自举（零手写原型内核）

以下每一行均直接编译自仓库内的真实 `.vuro` 文件——全部先通过 Lean 4 `vuro_hir_tv` 翻译验证，再输出原生 C11、`.node` 插件、CUDA PTX 或 `.wasm`（Wave 4 全部路径均已退役 `kernels.c`、`w7_cuda.cu` 与手拼 Wasm 字节码；Wave 3 旧原型仅冻结保留供历史门禁复现）：

| 目标与真实 `.vuro` 源码 | JS / V8 基线 | `.vuro` 编译产物实测 | 几何平均加速比（95% CI） | 等价性、内存与验证说明 |
| :--- | ---: | ---: | :---: | :--- |
| **`vuro run`**（`hello_physics.vuro`，C11 兜底） | — | Linux **`45.6 ms`** / Mac **`86.6 ms`** | **零 LLVM**（缓存命中 `6.0 ms`） | `PLT-012` 门禁代表性实测（`< 300 ms` 预算，仅需系统 `cc`）；`M-006` 达成 `3/3` Lean TV PASS（[门禁](verify/gates/PLT-012.sh)、[收据](verify/waves/wave4_receipt.json)） |
| **`W4_vx` N-API**（`w4_bodies.vuro -> .node`，Node v22） | `10.57 ms`（中位） | `1.34 ms`（中位） | **`7.85x`** `[7.84x, 7.86x]` | 65,536 刚体 × 50 步，`rel_err < 1e-11`，9/9 安全全过，零 `kernels.c`（[收据](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`W5_vx` N-API**（`w5_scan_hash.vuro -> .node`，Node / Bun） | `185.98 ms` / `286.90 ms`（中位） | `10.41 ms` / `10.39 ms`（中位） | Node **`17.87x`** `[17.86x, 17.89x]` · Bun **`27.66x`** `[27.55x, 27.84x]` | 16 MiB 严格 RFC 3629 UTF-8 + SipHash-1-3（Bun 吞吐 `1,539.8 MiB/s`）（[收据](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`W3_vx` N-API**（`w3_json_edge.vuro -> .node`，Node v22） | `112.22 ms`（中位） | `9.83 ms`（中位） | **`11.55x`** `[11.37x, 11.74x]` | 严格 RFC 8259 深度 64 + 重键 + 孤立代理项拦截 + SipHash-1-3（[收据](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **边缘沙箱**（`vuro-edge-serve` + `w3_json_edge.vuro`） | — | **`2.28 MiB`** / 100 租户 | **`3/3`** 恶意租户攻击隔离 | Linux `/proc/smaps_rollup` PSS（`2,338 KiB`）；拦截 128 层 JSON 炸弹（`422`）、超限配额（`413`）、死循环看门狗（`408`，`52.1 ms`）（[收据](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`W7_vx` GPU**（`w7_stencil_vsearch.vuro -> PTX`，RTX 3090） | `83.89 ms`（均值） | `0.120 ms` 核耗时 / `0.163 ms` 启动+回传（均值） | **`697.09x`** `[678.62x, 716.06x]` | `.vuro` 直出 `PTX sm_86`（零 `nvcc`/`.cu`），`max_rel_err 1.84e-7`，7/7 `argmax` 精确一致；启动+同步+结果回传（不含 80 MiB H2D）**`513.90x`**；冷进程内 `wall_ms`：`251.94 ms`（含 `cuCtxDestroy` 外部进程墙钟 `303.82 ms`）vs Node `179.75 ms`（[收据](targets/parallel_gpu/shader_dogfood/gpu004_receipt_sansha249.json)） |
| **Web 交互 Demo**（`scene_grid.vuro -> Wasm32`，1 万节点 × 30 帧） | `21.90 ms`（均值） | `3.95 ms`（均值） | **`5.54x`** `[5.43x, 5.64x]` | 纯 Rust 零 LLVM `7,005 B` `.wasm`（`817 B` `name` 段）；**5 端比特级 `CRC32 0xcdd752c7`**（macOS/Linux Wasm == macOS/Linux C11 原生 == JS 参考；Linux 收据 + `MIG-005.sh` 跨 OS 门禁）；`memory.grow` 纪元守卫通过（[收据](targets/migrate/web_demo/mig005_receipt_sansha249.json)） |

### 2. 原生 `VuroCore` 全谱系基线（`W1–W8`，Wave 2）

对照 Node.js `v22.14.0` 的原生引擎基线数据（[wave2_receipt.json](verify/waves/wave2_receipt.json)）：

| 基准项 | V8（`Node v22.14.0`，均值） | `VuroCore`（均值） | 几何平均加速比（95% CI） | 口径与说明 |
| :--- | ---: | ---: | :---: | :--- |
| **`W1`** 冷启动（`200` 次拉起） | `2,288.4 ms`（`11.44 ms/次`） | `62.5 ms`（`0.313 ms/次`） | **`36.59x`** `[36.01x, 37.18x]` | 死码剥离 AOT ELF（`edge_pack`） |
| **`W2`** 100 沙箱内存（`PSS`） | `987.71 MiB`（`1,011,419 KiB`） | `6.21 MiB`（`6,357 KiB`） | **`159.11x`** `[158.88x, 159.35x]` | 100 并发沙箱 `/proc/smaps_rollup` 实测 PSS |
| **`W3`** 零拷贝 HTTP/JSON I/O | `49.75 ms` | `3.63 ms` | **`13.72x`** `[12.91x, 14.58x]` | 模式特化 Rust SIMD 编解码 + `io_uring` |
| **`W4`** ECS / SoA 物理计算 | `157.50 ms` | `3.42 ms` | **`46.18x`** `[42.92x, 49.69x]` | `.vuro` -> `VuroHIR` -> MLIR-20/LLVM-20 AOT 二进制 |
| **`W5`** UTF-8 + BLAKE3 吞吐扫描 | `1,063.34 ms` | `26.23 ms` | **`40.57x`** `[39.07x, 42.13x]` | AVX-512 向量扫描管线 |
| **`W6`** 多核图遍历（vs V8 单线程） | `154.42 ms` | `8.01 ms` | **`19.28x`** `[18.56x, 20.03x]` | M:N 工作窃取（触及单 CCD 96 MiB L3 屋顶线 87%，[L-001](canon/lessons.tsv)） |
| **`W6_pool`** 多核（vs `worker_threads`） | `63.75 ms` | `8.46 ms` | **`7.54x`** `[6.94x, 8.20x]` | 零 Isolate 隔离拷贝、零 STW 停顿 |
| **`W8`** 10 万行自编译（`100,828 LOC`） | — | Dev `1.05 s` / Rel `4.13 s` | **PASS**（上界 `1.31 s` / `4.48 s`） | 100 模块、5,800 函数、32 线程 |

- **6 项 CPU 延迟几何平均（`W1, W3, W4, W5, W6, W6_pool`）**：**`22.70x`** vs Node.js v22*（含 `W2` PSS 与 Wave 2 `W7` GPU 原型的 8 项综合几何平均为 `43.35x`；Wave 4 已以 `.vuro` 直编的 `W7_vx` `697.09x` 核加速彻底取代旧手写 `.cu` 原型）*。
- **V8 差错对照**（`targets/migrate/diff_fuzz/`）：**60/60** 零偏差通过（中位加速 `12.28x`，SoA 管道几何平均 `41.40x`）。

---

## 跑分容易刷，真正难的是把底层不变量与编译器优化全部封死

成熟引擎真正的护城河，是**藏在源码深处的非 API 安全不变量与编译优化正确性**。我们对 `v8/v8@b280bda3` 的 **16 个核心源码文件做了 1:1 逐行审计**（600+ 条 `path:line` 引用，见 [docs/learn/v8_gap_matrix.md](docs/learn/v8_gap_matrix.md)），封堵了 **13 组真实缺口（`G01–G13`）**：

- **内存与沙箱安全**：出带元数据表 + `PROT_NONE` 护栏页（`VirtualCage`）；触顶 `RETIRED_GEN = 0xFFFFFFFF` 永久退休的有限 `u32` 句柄 + 运行时 `TagRange` + 宿主 `zap()`；按沙箱软硬 OOM 配额与确定性 OOM 故障注入。
- **执行中断与缓冲边界**：无锁 `VuroStackGuard` 三级中断格（`TerminateOnly < NoHeapWrites < AnyEffect`）+ 不可捕获 `!Terminate` 跨栈传播；词法 `lease(buf)` / `ExternalBufferLease` 阻止租约期 `detach`/`resize`/`memory.grow`；`SharedSlice<T>` 强制纯原子访问。
- **数值、解析、并发与哈希**：零 UB `DoubleToInt32`、穷举 65,536 位模式验证的 `f64_to_f16`、`INT64_MIN / -1` 陷阱保护；迭代式有界深度 RFC 8259 JSON 校验器拦截 10,000 层嵌套 DoS 与孤立 UTF-16 代理项；公平 `FutexQueue` 消除丢唤醒；加盐 SipHash-1-3（`kZeroHash = 27`）。

形式化验证精确卡在黄金投入边界——**TCB 状态机 + 向上扩一层到 `VuroHIR` 翻译验证**（Lean 4 全库仅 `6,953 LOC`，绝不陷入 CompCert 式十万行机器码全证泥潭）：

- **`102` 条公理纯净公开定理**：**`VuroFormal`（18）** + **`VuroModel`（47）** + **`VuroHirTV`（37）**，**0 `sorry`**、**0 自定义 `axiom`**、**0 `native_decide`**，全部经 `leanchecker` 内核校验。
- **`VuroHIR` 翻译验证（`VuroHirTV.hir_passes_sound`）**：形式证明 Deforestation 管道融合、64 字节 Auto-SoA 列式布局与 30 位 Perceus sticky FBIP 复用（`RC_STICKY = -0x4000_0000`）的语义等价性，配套可执行验证器 `vuro_hir_tv`（`27/27` 正反证人自检通过，且在 `M-006` 中对全部 7 个自举 `.vuro` 程序达成 **`19/19` 实时 `TV_PASS`**）。
- **Lean 4 引导锁步 MBT**：驱动 `vuro_model_oracle` 与真实 Rust/C 实现锁步执行 `12,763` 步（5 组种子共 `63,890` 步），达成 **0 偏差**、**`89/89（100.0%）` 可达格全覆盖**与 **`0/27` 不可达格触发**。套件同步包含 DDMIN 自动收缩（`65 -> 4` 步）、**45/45** 三路比特等价（`Lean 4 == MLIR-20 ELF == Node v22 JS/Wasm`），以及 Linux x86_64 下 **ASan/LSan/UBSan + 4 线程 TSan 全 PASS***（注：测试工具链未安装 Miri，收据中标注 `not_installed_in_toolchain`）*。
- **实机捉到的真 Bug**：Bun 1.3.14 实测直接抓出 JavaScriptCore N-API `FastTypedArray` 物化前悬空旧指针陷阱；锁步 MBT 照出 5 处规范与实现边界裂缝（Perceus 30 位 sticky 保护带、零长租约、`zap()` 延迟代际自增、DMA 投毒位图及软配额 `>=` / `>` 边界），Clang-20 UBSan 另捕出 C11 在 `w == 1` 时的无符号回绕。

---

## 诚实边界、当前成熟度与三层插拔定位

### 当前成熟度矩阵（Wave 4 —— `Vuro v1.2`）

| 层级 | 今日已可运行并实机验证的能力 | 代码位置 | `v2.0` 后续规划（[战略宪法](vurolang/ARCHITECTURE_CONSTITUTION.md)） |
| :--- | :--- | :--- | :--- |
| **`.vuro` 语言（`v1.2`）** | 12 宽度标量（`u8..f64`, `f16`, `u8_clamped`）、零堆分配 `Result<T,E>`+`?`、`!Terminate`、`SharedSlice<T>`、词法 `lease`、`extern host/webidl/wit`、`@export(napi\|web\|faas)`、`@shader`、静态 CSR `signal`/`derived`、30 位 Perceus sticky、无溢出 `BoundsCheckShift` | `platform/{spec,frontend,hir,vuro_v12}/` | `monotonic enum`、自动吐出 Lean 4 覆盖义务的 `spec machine` 语法块 |
| **三后端与开发体验** | 零 LLVM C11 兜底后端（`vuro run <0.1s`）、纯 Rust 零 LLVM Wasm32（`vuro-wasm`）、MLIR-20/LLVM-20 涡轮档、直出 CUDA PTX/WGSL/SPIR-V（`vuro-shader-dogfood`）、`vuro-lsp-lite` + TextMate 语法 | `platform/{c11_backend,mlir_backend,lsp_lite}/`、`targets/{migrate/wasm_backend,parallel_gpu/shader_dogfood}/` | MLIR-20 GPU/CPU 自动调优配置与编辑器插件打包分发 |
| **运行时、N-API 与边缘** | 零依赖 Rust + C11 安全加固（`libvuro_hardening.a`）、`.vuro` 直编 `vuro_addon_vx.node`（Node/Bun 9/9 PASS）、单命令多租户 HTTP `vuro-edge-serve`、1 万节点交互式 `web_demo`（`index.html`） | `platform/{pal,runtime_mem,hardening}/`、`targets/cpu_io/edge_runner/`、`targets/migrate/web_demo/` | 多机边缘集群调度与更丰富的 WebIDL/WIT 绑定库 |

### 三层稳定插拔边界

| 插拔层级 | 稳定插拔边界 | `libv8.so` 还在吗？ | 最适合的场景 |
| :--- | :--- | :---: | :--- |
| **第 1 层：服务端 / 桌面热插拔** | 官方 Node-API v8（由 `.vuro` 直编 `.node`） | 在（继续跑 Express / npm 胶水） | 接入存量 Node / Bun / Electron 服务，替换占 10–20% 代码却吃掉 80–95% CPU 的核心模块 |
| **第 2 层：现役浏览器热插拔** | 纯 Rust Wasm32 线性内存 + WebGPU `.wgsl` + `.mjs`/`.d.ts` | 在（继续跑 Blink DOM / Web API） | 重交互前端应用（编辑器、地图、3D、本地 AI、万级节点响应式面板），把计算移出主线程 |
| **第 3 层：原生全替代 / 边缘 FaaS** | 整进程 / `vuro-edge-serve` / `NativeVTable` C-ABI | **彻底移除，零 `libv8.so`** | 多租户边缘 FaaS 沙箱（`2.28 MiB` / 100 租户）、独立高性能服务、CLI 工具 |

**先替你回答三个最尖锐的问题：**

- **能把 `libvuro.so` 改名成 `libv8.so` 直接塞进 Chrome 或 Node 吗？**
  **不能。** `libv8.so` 暴露的是强耦合于 V8 内部对象布局与 1995 动态 JS 语义的不稳定私有 C++ ABI（`v8.h` / Oilpan GC）。去复刻 `v8.h` 就会把追踪式 GC 与单线程锁全部背回来。VURO 插在更高一层稳定边界上：**N-API**、**Wasm + WebGPU**，或**原生整进程 / `NativeVTable`**。
- **那 3,000+ 个浏览器 Web API 你们都重写完了吗？**
  **没有，而且战略宪法明文规定不做。** HTML5 解析、CSS 排版、Blink DOM、HarfBuzz、Skia、WebRTC 与音视频解码明确外包给宿主浏览器。VURO 交付的是**声明式 `WebIDL / WIT -> VURO` 自动化绑定流水线**（3 份示范规格 28 个方法，每份 `< 0.08 ms`），同时严守每个子系统低于 `10 万行` 的体量红线。
- **能解决 JS 单线程巨坑吗？老 JS 迁过来难不难？**
  **单线程问题从根上解决了**：纯效应 SoA 多核并行实机比 Node 单线程快 `19.28x`、比 `worker_threads` 快 `7.54x`，且通过 TSan 零数据竞争验证。**老代码迁移分档处理**：计算密集的严格 TypeScript 模块可经 `targets/migrate/ts_to_vuro/` + 60/60 差错对照迁移；依赖 `eval`/`Proxy`/原型链黑魔法的祖传动态 JS 明确留在 V8 兜底。

---

## 快速上手与可复现验证

以下每条命令均完全自包含（零外部 crates.io 下载、零 npm 包、零 `node-gyp`，本地直跑无需安装 2 GB LLVM-20）。环境要求：**Rust**（`cargo`）、**C11 编译器**（`cc` / `clang`）、**Node.js `v22+`**；如需独立复验 Lean 4 证明另需 **Lean 4**（`elan`，`v4.34.0`）。

```bash
git clone https://github.com/weiyangzen/vuro.git
cd vuro

# 1. 零 LLVM 亚 0.1 秒直接运行真实 .vuro v1.2 程序（自动探测 MLIR-20 或兜底 C11）
cargo build --manifest-path platform/c11_backend/Cargo.toml --release --bin vuro
./platform/c11_backend/target/release/vuro run platform/c11_backend/examples/hello_physics.vuro --backend auto

# 2. 用真实 .vuro @export(napi) 直编 vuro_addon_vx.node（零 kernels.c / 零 node-gyp）
#    并在本地 Node.js 实测 9/9 等价安全套件 + 多租户边缘沙箱（3/3 恶意攻击隔离）
cargo build --manifest-path platform/hardening/Cargo.toml --release
cargo build --manifest-path targets/cpu_io/edge_runner/Cargo.toml --release --bin vuro-edge-serve
./targets/cpu_io/edge_runner/target/release/vuro-edge-serve build-napi \
  --vuro-dir targets/cpu_io/napi_plug/vuro_src --out-dir /tmp/vuro_napi_vuro
node targets/cpu_io/edge_runner/bench/verify_vuro_napi.mjs --addon /tmp/vuro_napi_vuro/vuro_addon_vx.node
./targets/cpu_io/edge_runner/target/release/vuro-edge-serve serve \
  targets/cpu_io/napi_plug/vuro_src/w3_json_edge.vuro --bind 127.0.0.1:0 --self-test

# 3. 纯 Rust 零 LLVM 将 1 万节点 scene_grid.vuro 同源编译为 Wasm32 与原生 C11，校验比特级 CRC32 一致
cargo build --manifest-path targets/migrate/wasm_backend/Cargo.toml --release --bin vuro-wasm
./targets/migrate/wasm_backend/target/release/vuro-wasm build \
  targets/migrate/web_demo/scene_grid.vuro --out-dir /tmp/vuro_web_demo_dist
./platform/c11_backend/target/release/vuro build \
  targets/migrate/web_demo/scene_grid.vuro --target native --backend c11 -o /tmp/scene_grid_native
node targets/migrate/web_demo/verify_demo.mjs \
  --dist /tmp/vuro_web_demo_dist --native-bin /tmp/scene_grid_native

# 4. 将真实 .vuro @shader 同步编译为 CUDA PTX + WebGPU WGSL + 二进制 SPIR-V（零 nvcc / 零 .cu）
cargo build --manifest-path targets/parallel_gpu/shader_dogfood/Cargo.toml --release --bin vuro-shader-dogfood
./targets/parallel_gpu/shader_dogfood/target/release/vuro-shader-dogfood compile \
  targets/parallel_gpu/shader_dogfood/vuro_src/w7_stencil_vsearch.vuro --out-dir /tmp/vuro_shader_out
ls -lh /tmp/vuro_shader_out

# 5. 独立内核复验全部 102 条 Lean 4 形式定理 + VuroHIR 翻译验证器自检（需 elan / Lean v4.34.0）
(cd formal && lake build && lake build vuro_hir_tv && lake env leanchecker VuroFormal && lake env leanchecker VuroModel && lake env leanchecker VuroHirTV)
./formal/.lake/build/bin/vuro_hir_tv --self-test
```

---

## 战略宪法、演进路线（`vurolang/`）与工程治理

- **[战略宪法与架构总纲](vurolang/ARCHITECTURE_CONSTITUTION.md)** —— 锁定 VURO 七条不可违背的演进红线：聚焦高 ROI 赛道（Node/Bun/Web 热插拔、多租户边缘 FaaS 与形式化可验证 AI-Native 内核，不做千万行通用浏览器）、强 Dogfood 单一真相源、三后端零门槛脊梁、90% AI-Native 语言 + 零门槛人类 CLI/LSP、精确扩界的 Lean 4 TCB + `VuroHIR` 翻译验证、按顺序打穿 Dogfood 实景验证，以及 `< 5,000 LOC` 原子交付。
- **[语言演进反思档案（`vurolang/`）](vurolang/README.md)** —— 收录 7 篇阶段反思与 [`v1.1 -> v2.0` 总纲路线图](vurolang/06_after_M-005_wave3_synthesis.md)；Sprint A（`v1.1`）、Sprint B（`v1.2`）及 Sprint C 的静态 CSR `signal`/`derived` 与统一 `@shader` 均已在 Wave 4 落地交付。
- **形式化工程治理（`34/34 [x]`，83 条依赖边）**：全部 5 份架构蓝图（`docs/00_Master_Blueprint.md` .. `docs/04_Leaf_Migrate_Blueprint.md`）、边界隔离规则与三波实测收据（`verify/waves/wave{2,3,4}_receipt.json`）均由 Lean 4 内核证书 [formal/StackCert.lean](formal/StackCert.lean) 认证。

## 许可证

本项目基于 [Apache License, Version 2.0](LICENSE) 开源。
