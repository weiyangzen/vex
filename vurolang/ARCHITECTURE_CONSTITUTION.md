# VURO 战略宪法与架构总纲（Present → Future Constitution）

> **生成依据**：Wave 1–3（27/27 `[x]`、`64,426 LOC`、65 条 Lean 4 定理、89/89 100% 状态覆盖）完成后，经三轮架构拷问（Grill Session）锁定的核心决策与演进红线。  
> **适用范围**：指导 Wave 4（`v1.1 → v1.2`）及后续全部语言、编译器、运行时与形式化验证演进。

---

## 一、现状坦诚诊断（Where We Stand Today）

| 维度 | 客观事实 | 核心短板 |
| :--- | :--- | :--- |
| **优势资产** | 64,426 LOC 零外部 crate 底座；6 项原生 CPU 延迟几何平均 **22.70x**（100 沙箱 PSS **159.11x**，GPU 核 **572.54x**）；65 条零 `sorry` Lean 4 定理 + 89/89（100%）锁步 MBT + ASan/UBSan/TSan 全过；`vuro-napi`（Node/Bun 8–35.6x）与 `vuro-web`（Wasm 11.15x）实机跑通 | 差异化护城河极强，但外部硬核读者一眼能看出原型与语言脱节 |
| **最大裂缝** | 仓库内真实 `.vuro` 源码仅 4 个文件（187 行）；`W3/W5/W6/W7/vuro-napi/vuro-web` 仍依赖手写 Rust/C11/CUDA/Wasm 原型；`.vuro` v1.0 尚未纳入 `u8/f16`、`Result<T, E>`、`SharedSlice<T>`、`@export` | 若继续堆砌独立 `<5k LOC` 模块，项目会退化成“高分原型博物馆” |
| **零门槛悬崖** | `vuro build` 当前强依赖 2 GB 级 LLVM-20 / MLIR-20 工具链；普通 Mac/Linux 开发者 clone 后无法 1 条命令跑通 `vuro run` | 严重阻碍开源社区试跑与真实业务接入 |

---

## 二、七条不可违背的演进宪法（Locked Decisions）

1. **市场聚焦与边界红线（`A + B + D`，砍掉千万行通用浏览器）**
   - 主攻三条高 ROI 赛道：**① Node/Bun/重交互 Web 热插拔算力替代（`vuro-napi` / `vuro-web`）**、**② 独立多租户边缘 FaaS 沙箱运行时（`VuroCore Edge Runner`）**、**③ 形式化可验证 AI-Native 开源技术标杆**。
   - 明确**不做**千万行级 HTML5/CSS/Blink 通用浏览器壳子；任何单块任务/子系统**绝不超过 10 万行**（所有蓝图项继续严守 `< 5,000 LOC`）。

2. **强 Dogfood 删旧原型铁律（Single Source of Truth）**
   - 每当 `.vuro` v1.1/v1.2 打通一个正式后端（`napi` / `wasm` / `wgsl` / `CUDA PTX` / `Edge FaaS`），**必须用真实 `.vuro` 重写对应核心内核，并删除或归档原先手写的 C11 / CUDA / Wasm 发射器原型**，确保 `.vuro` 编译器是全栈唯一真相源。

3. **三后端协同脊梁：零依赖快路径 + 满血涡轮档**
   - **本地零依赖 CPU / N-API 路径（`VuroHIR -> C11`，`< 2,500 LOC`）**：任意带系统 `cc`/`clang` 的 Mac/Linux 机器无需安装 2 GB LLVM-20，`< 0.3 s` 直接跑通 `vuro run app.vuro` 与 `vuro build --target napi`。
   - **纯 Rust 零 LLVM Web 路径（`VuroHIR -> Wasm32` 直出后端）**：将现有 `wasm_emit.rs` 升级为正式 `VuroHIR -> Wasm32` 编译器（输出超小死码剥离 `.wasm` + `name` 段 + `.wgsl` + `.mjs/.d.ts`），本地毫秒级编译，零 LLVM 依赖。
   - **生产/异构满血档（`VuroHIR -> MLIR-20 / LLVM-20 / CUDA PTX / SPIR-V`）**：检测到 LLVM-20/CUDA 时自动切换 AVX-512 / ThinLTO / GPU 卸载涡轮档。

4. **90% AI-Native + 零门槛人类 CLI/阅读体验**
   - 语言本身坚持 **90% 面向 AI Agent 高一次通过率**（零语法糖、唯一规范写法、结构化 JSON `fix_hint`、显式 `effect`/`pre`/`post` 契约）；
   - 同步补齐 **零门槛人类入口**（干净三语文档、1 条 `vuro run` / `vuro build --target napi|web|faas` 命令、轻量 LSP 语法高亮与诊断跳转），**拒绝在早期分散精力做重型 IDE 或庞大包管理生态**。

5. **Lean 4 形式化护城河精确扩界：TCB + `VuroHIR` 翻译验证**
   - 在现有 65 条定理 + 89/89（100%）锁步 MBT 基础上，**仅向上扩一层**：将 `VuroHIR` 最核心的三项语义变换（**Deforestation 管道融合**、**Auto-SoA 列式布局变换**、**Perceus 30 位 sticky FBIP 复用插入**）纳入 **Lean 4 翻译验证（Translation Validation，`VuroHirTV.hir_passes_sound`）**；
   - **绝不碰** 15 万行级 CompCert 式 LLVM/机器码后端全证，把形式化代码体量严格控制在可维护的 `< 10,000 LOC` 黄金区间。

6. **按顺序打穿 Dogfood 实景验证（拒绝空转跑分）**
   - **Phase 1（后端与边缘闭环）**：`.vuro` v1.1/v1.2 + C11 兜底后端 + Lean 4 `VuroHIR` 翻译验证 → 打穿 **`.vuro -> @export(napi)`（删手写 C11 核）+ 单机版 `VURO Edge Sandbox Runner` + `@shader` 统一 GPU 核（删手写 `w7_cuda.cu`）**；
   - **Phase 2（重交互 Web 实景）**：纯 Rust `VuroHIR -> Wasm32` 正式后端 + 声明式 `signal`/`derived` + `extern webidl/wit` → 打穿 **1 万节点真实交互 Web Canvas/Grid 实景 Demo（Wasm 与原生 C11 比特等价）**。

7. **全链路 `< 5,000 LOC` 原子交付与 `b3elean` 治理不倒退**
   - Wave 4 共 7 项蓝图任务（`PLT-011..013`、`CIO-006`、`GPU-004`、`MIG-005`、`M-006`），全部 `< 5,000 LOC`，严守三层边界隔离、`oracle_contract.md` 不可变与 Master-only `[x]` 验收。

---

## 三、Wave 4 蓝图全景映射（34 节点认证栈）

| 蓝图项 | 层级 | 预算 | 对应宪法原则 | 核心交付与 Dogfood 替换目标 |
| :--- | :---: | :---: | :--- | :--- |
| **`plt#PLT-011`** | `L6` | `<4,500` | 语言闭环 + AI-Native | `Vuro v1.1–v1.2` 语言内核：12 宽度原语、`Result<T,E>`+`?`、`SharedSlice<T>`、词法 `lease`、`extern host/webidl/wit`、`@export(napi\|web\|faas)`、`@shader`、`signal/derived`、30 位 Perceus sticky、无溢出减法右移边界 |
| **`plt#PLT-012`** | `L6` | `<3,500` | 零门槛 CLI + C11 兜底 | 零依赖 `VuroHIR -> C11` 后端（`<2.5k LOC`）+ `vuro run/build --backend auto\|c11\|mlir` 统一入口 + 轻量 LSP 语法/诊断服务 |
| **`plt#PLT-013`** | `L6` | `<4,500` | Lean 4 `VuroHIR` 翻译验证 | `VuroHirTV.hir_passes_sound`（0 `sorry`/0 自定义公理）：形式验证 Deforestation、Auto-SoA、Perceus 30 位复用插入 + 可执行 `vuro_hir_tv` 校验器 |
| **`cio#CIO-006`** | `L7` | `<4,500` | Dogfood Phase 1（N-API + Edge） | 真 `.vuro` 编译出 `@export(napi)` `.node` 插件（替换手写 `kernels.c` 原型）+ 单命令多租户 **`VURO Edge Sandbox Runner`**（Node/Bun + 100 沙箱实测） |
| **`gpu#GPU-004`** | `L7` | `<4,000` | Dogfood Phase 1b（统一 `@shader`） | 真 `.vuro @shader(workgroup = N)` 直出 CUDA PTX（替换手写 `w7_cuda.cu` 原型）+ `.wgsl` + SPIR-V，RTX 3090 实机等价与性能复验 |
| **`mig#MIG-005`** | `L7` | `<4,800` | Dogfood Phase 2（纯 Rust Wasm + Web Demo） | 纯 Rust `VuroHIR -> Wasm32` 正式后端（零 LLVM，替换手拼字节码原型）+ 真 `.vuro` 编写的 **1 万节点交互 Web Canvas/Grid 实景 Demo**（V8 Wasm == 原生 C11 等价） |
| **`top#M-006`** | `L8` | `<1,500` | Wave 4 总验收封板 | 34/34 `[x]`、`VuroFormal` + `VuroModel` + `VuroHirTV` 三套 Lean 4 内核定理 + `StackCert.lean` + Dogfood 删旧原型审计 + `wave4_receipt.json` |
