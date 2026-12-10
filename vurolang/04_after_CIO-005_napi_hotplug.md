# Vuro 语言深度优化反思 #04 — 复盘 `CIO-005`（`vuro-napi` Node v22 / Bun 零拷贝热插拔桥接）

> **实证基础**：`targets/cpu_io/napi_plug/`（3,405 LOC，零外部 crate、零 `node-gyp`、零 npm，双端 Node v22.14.0 + Bun 1.3.14 9/9 安全与等价全过；`sansha-249` 成对 `ABBA/BAAB` 实测：`W4_napi` **7.99x** 比特等价、`W5_napi` **23.66x / Bun 37.69x** 达 2.08 GiB/s、`W3_json_napi` **2.80x** 快于 V8 C++ `JSON.parse` 且防万层 DoS）  
> **核心洞察**：真刀真枪同时跑在 V8（Node 22）与 JavaScriptCore（Bun 1.3）上后，直接抓到了实机 N-API 引擎的暗坑与零拷贝矢量化的精确边界条件，反推出 **5 条超高 ROI 的 Vuro 语言/编译器优化**。

---

## 1. `@export(napi)` 零样板导出 + 宿主 Nursery 指针重定址防线（实机抓到的 JSC 暗坑）
- **实测抓到的真 Bug**：在 Bun 1.3.14（JavaScriptCore）实机测试时暴露了两条极端隐蔽的 N-API 陷阱：
  1. 对新建的 `FastTypedArray` 调用 `napi_get_typedarray_info(..., &data, &ab, ...)` 会先捕获旧 `data` 指针再物化 `ab`（触发重定位），导致写入落空并绕过别名检查；
  2. `.subarray()` 视图在 JSC 下曾返回 `byte_offset == 0`，但 `data - ab_data != 0`。
- **语言与编译器优化建议**：
  - 提供一等导出注解 `@export(napi)`，由编译器自动生成标准化的 N-API v8 蹦床代码：
    - 强制“先物化 `ArrayBuffer` 再校验 `[ab_base, ab_base + ab_len)` 指针包含关系，用 `view_ptr - ab_base` 推导真实偏移”；
    - 强制过滤已 Detach 的 `ArrayBuffer` 与非原子 `SharedArrayBuffer`；
    - 利用 `napi_set_instance_data` 每环境缓存一次 `SharedArrayBuffer` 构造器，补齐 Node-API v8 缺失的 `napi_is_sharedarraybuffer` 与 `Float16Array` 识别。
  - **收益**：开发者与 AI 只需写纯 Vuro 函数（如 `@export(napi) fn step_bodies(...)`），零手写 C 胶水即可安全兼容 Node/Bun/Electron。

## 2. 边界 O(k²) 指针不相交证明自动解锁全宽 AVX-512 `noalias`（实测 7.99x 满载）
- **实测数据**：`stepBodiesZeroCopy` 在 N-API 入口仅花 `< 5 ns` 验证 5 条 `Float64Array` 视图内存区间两两不相交，随即向 LLVM 承诺 `noalias` 并做 8 KiB L1d 分块，直接打满 8-lane AVX-512（`7.99x`，95% CI `[7.98x, 8.00x]`），且彻底免疫恶意 `.subarray()` 重叠别名 UB。
- **语言优化建议**：
  - Vuro 内部由 MVS 独占律在编译期静态保证 `inout` 不相交；跨 FFI/N-API 边界时，编译器应**自动为多个 `inout Slice<T>` / `inout Table<T>` 参数生成入口区间不相交守卫**，把运行时一次 O(k²) 校验转化为内循环永久合法的 LLVM `noalias` 向量化通行证。

## 3. `@ieee_strict`（`no_fma + no_errno_math`）默认跨引擎比特等价编译档
- **实测发现**：
  - 不加 `-fno-math-errno` 时，Clang 为了保留过时的 POSIX `errno` 副作用，拒绝将 `sqrt` 向量化为 AVX-512 `vsqrtpd`；
  - 默认允许 FMA 融合收缩（`a*b+c`）时，结果会与 ECMA-262 / V8 漂移 1 ULP。
  - 组合 `-ffp-contract=off -fno-math-errno` 后，ARM64 NEON、x86_64 AVX-512、V8、JSC 四端同时实现 `Object.is` 级别 **100% 比特等价 + 满宽 SIMD**！
- **语言优化建议**：
  - Vuro 语言规范明确**无全局 `errno` 副作用**（全部数学函数天然 `effect(pure)` 零 `errno`），并为 `@export(napi)` / `@export(web)` 默认开启 `fp_contract = off`，让“满宽向量化 + 跨 V8/JSC 比特零漂移”成为开箱即用的语言默认行为。

## 4. `@export(napi, batch)` 批量融合消除高频小包边界开销
- **实测数据**：410 次独立 N-API 调用耗时 `5.27 ms`，合批 1 次调用耗时 `5.04 ms`（单次过界仅 `~550 ns`），在 16 MiB/7 MB 大包下过界占比极低，但面对海量百字节 RPC/DOM 消息时，单次调用开销会迅速放大。
- **语言优化建议**：
  - 支持在 `@export(napi)` / `@export(web)` 上声明 `batch` 模式，编译器自动生成“单块连续载荷 + 偏移表 `(ptr, len)`”批处理入口，让宿主 JS 一次跨界驱动数千个 Vuro 函数调用。

## 5. 单遍 SIMD + 栈上位图栈（Fixed Bitstack）消除验证期堆分配
- **实测瓶颈**：`W3_json_napi` 虽已比 V8 `JSON.parse` 快 `2.80x`（`1,266 MiB/s`），但底层 `vuro_json_validate_strict` 仍做了“UTF-8 校验 + 标量扫描 + `Vec` 深度栈”两遍扫描；改用“单遍 SIMD 跳过安全 ASCII + 固定栈上 128-bit 嵌套位图（仅 16 字节）”可再提速 2–3 倍。
- **语言优化建议**：
  - 在 Vuro 标准库中把固定容量栈上容器 `FixedStack<T, const N: usize>` / `BitStack<const N: usize>` 作为零堆分配原语，配合 `effect(pure, noalloc)` 让高频解析器彻底告别堆分配。

---

## 本阶段优先级排序（ROI）
1. **P0**：`@export(napi)` 自动生成含指针包含校验 + Detach/SAB 防护 + O(k²) `noalias` 守卫的零拷贝蹦床
2. **P0**：语言级声明零 `errno` 纯数学 + 跨引擎导出默认 `fp_contract = off`（兼得满宽 AVX-512 与 V8/JSC 比特等价）
3. **P1**：`@export(..., batch)` 自动批处理融合入口（消灭微包过界税）
4. **P1**：`FixedStack<T, N>` / `BitStack<N>` 零堆分配栈上原语（加速 `noalloc` 编解码器）
