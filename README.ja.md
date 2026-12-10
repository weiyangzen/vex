# VURO — `Vuro`言語＋`VuroCore`エンジン

> ### **Verify Upfront, Run Optimally.** — 事前検証で、最適実行。
> 公式サイト：**[vurolang.com](https://vurolang.com)**

[English](README.md) ・ [简体中文](README.zh-CN.md) ・ **日本語**

[![Website: vurolang.com](https://img.shields.io/badge/Website-vurolang.com-0969da.svg)](https://vurolang.com)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Lean 4: 102 Theorems / 0 sorry](https://img.shields.io/badge/Lean_4-102_Theorems_%C2%B7_0_sorry-2ea44f.svg)](formal/Proofs/VuroHirTV.lean)
[![VuroHIR TV: 19/19 Certified](https://img.shields.io/badge/VuroHIR_TV-19%2F19_Certified-2ea44f.svg)](verify/waves/wave4_receipt.json)
[![State Coverage: 100%](https://img.shields.io/badge/Lean_4_MBT-89%2F89_Reachable_(100%25)-2ea44f.svg)](verify/formal_mbt/mbt_coverage_receipt.json)
[![Zero External Crates](https://img.shields.io/badge/Rust_Deps-0_External_Crates-informational.svg)](verify/waves/wave4_receipt.json)

> **3D V-Cache搭載の16コアCPUとRTX 3090を2基積んだワークステーションが、1995年設計のシングルスレッド前提の動的オブジェクトグラフの待ちだけで実行時間の90%を浪費する理由はありません。**

**VURO**は、**コンパイラによる最適化に適したAIネイティブ・ゼロGC・完全静的な言語（`Vuro v1.2`）**と、**3つのバックエンドを備えた疎結合な実行エンジン（`VuroCore`）**を協調設計したプロジェクトです。JavaScriptの動的ヒープに新しいJIT層を継ぎ足すのではなく、1995年の動的スクリプト由来の制約を設計段階から切り離しました。**単一の`.vuro`ソース**を、Lean 4の翻訳検証（Translation Validation）を通過した`VuroHIR`経由で次の4つの実行ターゲットへ直接コンパイルします。

- **LLVM不要のC11ネイティブ実行パス（`vuro run`コールド起動`< 0.1 s`）**：システムの`cc`だけで即座にビルド・実行できます。
- **ゼロコピーのNode.js／Bun向け`.node`アドオンとマルチテナントHTTPエッジサンドボックス（`@export(napi | faas)`）**：`node-gyp`を使わずに既存のホストプロセスへ組み込んだり、軽量エッジ環境として起動したりできます。
- **CUDA PTX（`sm_86`）・WebGPU `.wgsl`・バイナリSPIR-Vの直接出力（`@shader(workgroup = N)`）**：`nvcc`や手書きの`.cu`を使わず単一ソースからGPUコードを生成します。
- **Pure Rust・LLVM不要のWebAssembly（`.wasm`＋`.mjs`/`.d.ts`）**：ブラウザ上のV8 WasmとネイティブC11のあいだで`CRC32`のビット単位一致を達成しています。

| 評価軸（Node.js `v22.14.0` V8比較および独立検証ゲート） | 実測結果 | 計測条件・実測データ |
| :--- | :---: | :--- |
| **LLVM不要のローカル実行**（`vuro run`、C11フォールバック） | Linux **`45.6 ms`**／Mac **`86.6 ms`**（コールド、キャッシュ時`6.0 ms`） | `PLT-012`検証ゲートの代表値（上限`< 300 ms`）、LLVM-20不要（[検証ゲート](verify/gates/PLT-012.sh)） |
| **`.vuro`直接コンパイルのNode/Bun組み込み**（`@export(napi)` `.node`） | Node **`7.85x〜17.87x`**・Bun **`27.66x`** | 100% `.vuro`から生成（Wave 4で`kernels.c`を廃止）、安全性・等価性テスト9/9パス（[実測データ](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **マルチテナントエッジサンドボックス**（`vuro-edge-serve` HTTP Runner） | **`2.28 MiB`**／100テナント・悪意あるテナント攻撃**`3/3`**隔離 | Linux `/proc/smaps_rollup`によるPSS実測（`23.38 KiB`/テナント）（[実測データ](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`.vuro @shader` GPUオフロード**（RTX 3090直接PTX） | カーネル実行時間**`697.09x`**（`0.120 ms` vs `83.89 ms`） | 100% `.vuro -> PTX`（`nvcc`/`.cu`不要）、`argmax`完全一致（[実測データ](targets/parallel_gpu/shader_dogfood/gpu004_receipt_sansha249.json)） |
| **`.vuro` -> Pure Rust Wasm32**（1万ノードのインタラクティブデモ） | **`5.54x`** vs JS VDOM・**`7,005 B`** `.wasm` | 5系統すべてでビット単位一致（`CRC32: 0xcdd752c7`、macOS/Linux Wasm == C11 == JS）（[実測データ](targets/migrate/web_demo/mig005_receipt_sansha249.json)） |
| **ネイティブCPU総合ベースライン**（`W1, W3〜W6_pool`の6項目幾何平均） | **`22.70x`**・`W2`の100サンドボックスPSS **`159.11x`** | ネイティブ総合スイート＋`100,828 LOC`を`1.05 s`でセルフコンパイル（[実測データ](verify/waves/wave2_receipt.json)） |
| **Lean 4証明・`VuroHIR`翻訳検証・ロックステップMBT** | 公開定理**`102`**件・実プログラム翻訳検証（TV）**`19/19`**・MBT **`89/89 (100%)`** | `0 sorry`、カスタム公理`0`、ASan/UBSan/TSanすべてパス（[実測データ](verify/waves/wave4_receipt.json)） |

---

## `Vuro v1.2`のコード例

トレーシングGCも、Rustの`'a`ライフタイム注釈も、実行時の隠しクラスもありません。すべての関数がシグネチャ上でエフェクトとエクスポート境界を明示し、`Table<T>`が構造体を64バイト整列のSoA（Struct-of-Arrays／列指向）レイアウトで自動的に配置します。`VuroHIR`がこれらを単一パスループへ融合し、コード生成前にLean 4の翻訳検証（健全性チェック）を通過させます。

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

**コンパイラによる解析・最適化のしやすさ**と**AIエージェントによる生成精度**を両立する4つの原則は次のとおりです。

1. **シンタックスシュガーを排した正規構文と構造化診断メッセージ**：各構文要素を1つの正規形に限定し、12種の明示的な固定幅スカラ型（`u8..f64`、`f16`、`u8_clamped`）を採用して暗黙の型変換を一切禁止しています（`VURO3101`）。モジュール依存を有向非巡回グラフ（DAG）に制限することで32スレッド並列コンパイルを実現し（100モジュール・`100,828 LOC`をDev `1.05 s`／Release `4.13 s`）、構造化JSONの`fix_hint`と軽量LSP（`vuro-lsp-lite`）によるクイックフィックスを備えています。
2. **可変値セマンティクス（MVS）＋レキシカル`lease`＋世代付きハンドル**：C-ABI互換のフラットな値型構造体、明示的な`inout`排他検査と自動$O(k^2)$ `noalias`ガード、ヒープ確保ゼロの`Result<T, E>`＋`?`および捕捉不能な`!Terminate`を備えています。さらに、借用中の`detach`/`resize`/`memory.grow`を遮断するレキシカル`lease(buf)`、統一された30ビットPerceus sticky再利用（`RC_STICKY = -0x4000_0000`）、上限`RETIRED_GEN = 0xFFFFFFFF`で永久失効（再利用不可）となる32ビット世代付きハンドルを組み合わせています。
3. **代数的エフェクト束（ラティス：`pure <= io <= async`）**：互いに素な領域を扱う`effect(pure)`処理が任意のスレッドスケジューリング下で可換であることをLean 4の定理`VuroFormal.pure_disjoint_commute`で証明しています。これにより、データ競合を起こさずにJavaScriptのシングルスレッド制約を乗り越えられます（`SharedSlice<T>`はアトミック操作のみを許可）。
4. **列指向`Table<T>`のデフォレステーション＋静的CSRリアクティブ機構＋`@shader`**：`.where`/`.update`/`.map`/`.sum`のメソッドチェーンを中間ヒープ確保ゼロの単一パスループへ融合します。`signal`/`derived`はコンパイル時に静的CSRの`u64`ダーティビットセットへ展開し、`@shader(workgroup = N)`は単一の`.vuro`カーネルからCUDA PTX・WGSL・SPIR-Vを直接生成します。

---

## アーキテクチャ全体像

```text
  .vuro v1.2ソース（14本の.vuroプログラム、1,004 LOC）/ .webidl・.wit定義
                 │
                 ▼
  ┌─────────────────────────────────┐  外部依存ゼロのDAG並列Rustフロントエンド＋vuro-lsp-lite
  │ platform/{spec,frontend,vuro_v12,│  12種スカラ・MVS・Result+?・lease・SharedSlice
  │          lsp_lite}              │  @export・@shader・signal/derived CSR・fix_hint
  └──────────────┬──────────────────┘
                 ▼
  ┌─────────────────────────────────┐  デフォレステーション・自動SoA（64B）・30ビットPerceus
  │  platform/hir + VuroHIR v1.2     │══▶ formal/ vuro_hir_tv（Lean 4翻訳検証：
  └──────────────┬──────────────────┘    37定理、コード生成前に19/19実行時TV_PASS）
                 ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                  シームレスな3バックエンド構成の実行基盤                │
  │  1. 高速パス：   VuroHIR -> ISO C11（<0.1s vuro run、LLVM不要、napi/faas）│
  │  2. Pure Rust：  VuroHIR -> Wasm32 + .mjs/.d.ts + .wgsl（LLVM不要）      │
  │  3. ターボパス： MLIR-20 / LLVM-20（-O3、AVX-512）・直接PTX / SPIR-V    │
  └──────────────┬──────────────────────────────────────────────────────────┘
                 ▼
  ┌─────────────────────────────────┐  VirtualCage（PROT_NONE）・タグ付きハンドル・StackGuard
  │ platform/{pal,runtime_mem,      │  サンドボックスOOMクォータ・ExternalBufferLease・厳密JSON
  │          hardening}             │  公平なFutexQueue・シード付きSipHash-1-3
  └──────────────┬──────────────────┘
                 ▼
  ┌─────────────────────────────────┐  Lean 4：VuroFormal（18）＋VuroModel（47）＋VuroHirTV（37）
  │   formal/ + verify/             │  = 計102定理（0 sorry）・MBT 89/89（100%）・TSan
  └─────────────────────────────────┘
```

| ディレクトリ | 役割 | 主な構成要素 |
| :--- | :--- | :--- |
| [platform/](platform/) | 言語・3バックエンド基盤・LSP | `spec/`、`pal/`、`runtime_mem/`、`hardening/`、`frontend/`、`hir/`、`mlir_backend/`、`vuro_v12/`、`c11_backend/`（`vuro` CLI）、`lsp_lite/`（`vuro-lsp-lite`） |
| [targets/cpu_io/](targets/cpu_io/) | CPU・I/O・N-API・エッジサンドボックス | `io_runtime/`、`codecs/`、`edge_pack/`、`ffi_wasm/`、`napi_plug/`（`vuro_src/*.vuro`）、`edge_runner/`（`vuro-edge-serve`） |
| [targets/parallel_gpu/](targets/parallel_gpu/) | マルチコア並列・`.vuro @shader` GPU | `multicore/`（M:Nワークスティーリング）、`simd_tiling/`、`gpu_offload/`、`shader_dogfood/`（`.vuro -> PTX/WGSL/SPIR-V`、`.cu`不使用） |
| [targets/migrate/](targets/migrate/) | 移行・クロスプラットフォーム配布・Web | `ts_to_vuro/`、`diff_fuzz/`（60/60一致）、`cross_dist/`（8ターゲット）、`web_plug/`、`wasm_backend/`（`vuro-wasm`）、`web_demo/`（`scene_grid.vuro`＋`index.html`） |
| [formal/](formal/) | Lean 4証明・翻訳検証器 | `VuroFormal`（18）・`VuroModel`（47）・`VuroHirTV`（37）＝計**102公開定理**、`vuro_model_oracle`、`vuro_hir_tv`、`StackCert.lean`（34/34） |
| [verify/](verify/) | 仕様固定ベンチマーク・MBT・受け入れゲート | `W1`〜`W8`計測ハーネス、`formal_mbt/`（100% Lean駆動MBT）、`gates/`（全34ゲート）、`waves/wave{2,3,4}_receipt.json` |
| [vurolang/](vurolang/) | 憲章・設計振り返り記録 | [ARCHITECTURE_CONSTITUTION.md](vurolang/ARCHITECTURE_CONSTITUTION.md)＋7本の振り返りレポート＋`v1.1 -> v2.0`ロードマップ |

リポジトリ全体は**`83,126`行のコアコード**（`platform: 25,807`・`formal: 6,953`・`targets: 39,925`・`verify: 10,441`）、全**`24`個のCargoマニフェスト**で構成されており、**crates.ioの外部クレート・npmパッケージへの依存はゼロ、`node-gyp`も不要**です。

---

## ベンチマーク：単一`.vuro`ソースのドッグフーディング実測とネイティブ総合検証

固定バージョンの**Node.js `v22.14.0`（V8）**および**Bun `1.3.14`（JSC）**との直接比較はすべて、**AMD Ryzen 9 9950X3D2**（16コア32スレッド、192 MiB L3 3D V-Cache、AVX-512）＋**NVIDIA RTX 3090 × 2**環境上で実施しています。仕様を固定した計測プロトコル（[docs/oracle_contract.md](docs/oracle_contract.md)）に基づき、`flock`によるロックで直列化したペア比較（**`ABBA/BAAB`**順、有効ペア`N = 7`、ウォームアップ除外、95%信頼区間）を採用しています。

### 1. Wave 4：単一`.vuro`ソースのドッグフーディング実測（手書きプロトタイプカーネル不使用）

以下の項目はすべて、リポジトリ内の実在する`.vuro`ファイルから直接コンパイルした成果物の実測値です。ネイティブC11・`.node`・CUDA PTX・`.wasm`の出力前にLean 4の`vuro_hir_tv`による翻訳検証を通過させており、Wave 4の全パスから手書きの`kernels.c`や`w7_cuda.cu`、手組みのWasmバイトコードを廃止しています（Wave 3プロトタイプは過去の検証ゲート再現専用として変更を凍結して保持）。

| ターゲット・`.vuro`ソース | JS / V8ベースライン | `.vuro`生成物の実測 | 幾何平均倍率（95% CI） | 等価性・メモリ・検証メモ |
| :--- | ---: | ---: | :---: | :--- |
| **`vuro run`**（`hello_physics.vuro`、C11フォールバック） | — | Linux **`45.6 ms`**／Mac **`86.6 ms`** | **LLVM不要**（キャッシュ時`6.0 ms`） | `PLT-012`検証ゲートの代表値（上限`< 300 ms`、システム`cc`のみ）。マイルストーン`M-006`（Wave 4完了ゲート）でLean TV `3/3`パス（[検証ゲート](verify/gates/PLT-012.sh)、[実測データ](verify/waves/wave4_receipt.json)） |
| **`W4_vx` N-API**（`w4_bodies.vuro -> .node`、Node v22） | `10.57 ms`（中央値） | `1.34 ms`（中央値） | **`7.85x`** `[7.84x, 7.86x]` | 65,536個の剛体 × 50ステップ、`rel_err < 1e-11`、安全性・等価性9/9パス、`kernels.c`不使用（[実測データ](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`W5_vx` N-API**（`w5_scan_hash.vuro -> .node`、Node／Bun） | `185.98 ms`／`286.90 ms`（中央値） | `10.41 ms`／`10.39 ms`（中央値） | Node **`17.87x`** `[17.86x, 17.89x]`・Bun **`27.66x`** `[27.55x, 27.84x]` | 16 MiBの厳密RFC 3629 UTF-8＋SipHash-1-3（Bun実測`1,539.8 MiB/s`）（[実測データ](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`W3_vx` N-API**（`w3_json_edge.vuro -> .node`、Node v22） | `112.22 ms`（中央値） | `9.83 ms`（中央値） | **`11.55x`** `[11.37x, 11.74x]` | 厳密RFC 8259深度64＋重複キー・孤立サロゲート遮断＋SipHash-1-3（[実測データ](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **エッジサンドボックス**（`vuro-edge-serve`＋`w3_json_edge.vuro`） | — | **`2.28 MiB`**／100テナント | 悪意あるテナント攻撃**`3/3`**隔離 | Linux `/proc/smaps_rollup`のPSS（`2,338 KiB`）。128階層JSON爆弾（`422`）、クォータ超過ペイロード（`413`）、無限ループのウォッチドッグ（`408`、`52.1 ms`）を隔離（[実測データ](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)） |
| **`W7_vx` GPU**（`w7_stencil_vsearch.vuro -> PTX`、RTX 3090） | `83.89 ms`（平均） | カーネル`0.120 ms`／起動＋同期＋結果取得`0.163 ms`（平均） | **`697.09x`** `[678.62x, 716.06x]` | `.vuro -> PTX sm_86`直接生成（`nvcc`/`.cu`不要）、`max_rel_err 1.84e-7`、7/7で`argmax`完全一致。起動＋同期＋結果のD2H転送（80 MiB H2D転送除外）は**`513.90x`**。コールド時のプロセス内`wall_ms`は`251.94 ms`（`cuCtxDestroy`込みの外部プロセス総時間`303.82 ms`）vs Node `179.75 ms`（[実測データ](targets/parallel_gpu/shader_dogfood/gpu004_receipt_sansha249.json)） |
| **インタラクティブWebデモ**（`scene_grid.vuro -> Wasm32`、1万ノード × 30フレーム） | `21.90 ms`（平均） | `3.95 ms`（平均） | **`5.54x`** `[5.43x, 5.64x]` | Pure Rust・LLVM不要の`7,005 B` `.wasm`（うち`name`セクション`817 B`）。**5系統すべてでビット単位一致（`CRC32: 0xcdd752c7`）**（macOS/Linux Wasm == macOS/Linux C11ネイティブ == JS参照実装。Linux実測データ＋`MIG-005.sh`クロスプラットフォーム検証）。`memory.grow`エポックガード通過（[実測データ](targets/migrate/web_demo/mig005_receipt_sansha249.json)） |

### 2. ネイティブ`VuroCore`総合ベースライン（`W1`〜`W8`、Wave 2）

Node.js `v22.14.0`に対するネイティブ実行エンジンの総合ベンチマーク計測結果です（[wave2_receipt.json](verify/waves/wave2_receipt.json)）。

| ワークロード | V8（`Node v22.14.0`・平均） | `VuroCore`（平均） | 幾何平均倍率（95% CI） | 計測条件・備考 |
| :--- | ---: | ---: | :---: | :--- |
| **`W1`**コールドスタート（`200`回起動） | `2,288.4 ms`（`11.44 ms`/回） | `62.5 ms`（`0.313 ms`/回） | **`36.59x`** `[36.01x, 37.18x]` | デッドコード除去済みAOT ELF（`edge_pack`） |
| **`W2`**100サンドボックスのメモリ（`PSS`） | `987.71 MiB`（`1,011,419 KiB`） | `6.21 MiB`（`6,357 KiB`） | **`159.11x`** `[158.88x, 159.35x]` | 100並列インスタンスの`/proc/smaps_rollup`によるPSS実測 |
| **`W3`**ゼロコピーHTTP/JSON I/O | `49.75 ms` | `3.63 ms` | **`13.72x`** `[12.91x, 14.58x]` | スキーマ特化Rust SIMDコーデック＋`io_uring` |
| **`W4`**ECS/SoA物理演算 | `157.50 ms` | `3.42 ms` | **`46.18x`** `[42.92x, 49.69x]` | `.vuro` -> `VuroHIR` -> MLIR-20/LLVM-20 AOTバイナリ |
| **`W5`**UTF-8検証＋BLAKE3ハッシュ走査 | `1,063.34 ms` | `26.23 ms` | **`40.57x`** `[39.07x, 42.13x]` | AVX-512 SIMD走査パイプライン |
| **`W6`**マルチコア・グラフ走査（vs V8 1T） | `154.42 ms` | `8.01 ms` | **`19.28x`** `[18.56x, 20.03x]` | M:Nワークスティーリング（1 CCDあたり96 MiB L3ルーフラインの87%、[L-001](canon/lessons.tsv)） |
| **`W6_pool`**マルチコア（vs `worker_threads`） | `63.75 ms` | `8.46 ms` | **`7.54x`** `[6.94x, 8.20x]` | Isolate間コピーなし、GCのSTW停止なし |
| **`W8`**10万行セルフコンパイル（`100,828 LOC`） | — | Dev `1.05 s` / Rel `4.13 s` | **PASS**（上限`1.31 s` / `4.48 s`） | 100モジュール、5,800関数、32スレッド |

- **CPUレイテンシ6項目の幾何平均（`W1, W3, W4, W5, W6, W6_pool`）**：Node.js v22比で**`22.70x`**です（`W2` PSS比およびWave 2の`W7` GPUプロトタイプを含む8項目複合幾何平均は`43.35x`。Wave 4では上記の`.vuro`直接コンパイル版`W7_vx`カーネル（`697.09x`）へ置き換え済み）。
- **V8差分ファジング**（`targets/migrate/diff_fuzz/`）：**60/60**ケース完全一致を確認しています（中央値`12.28x`、SoAパイプライン幾何平均`41.40x`）。

---

## 安全性と形式検証：ベンチマークだけでは測れない正当性

ランタイム実装で本当に難しいのはベンチマークの数字ではなく、**成熟したエンジンの深部に潜む、API仕様には現れないセキュリティ不変条件とコンパイラ最適化パスの正当性**です。本プロジェクトでは固定コミット`v8/v8@b280bda3`の**主要ソース16ファイルを1行ずつ監査**し（追跡可能な`path:line`参照600件超、詳細は[docs/learn/v8_gap_matrix.md](docs/learn/v8_gap_matrix.md)）、**13の具体的なギャップ（`G01`〜`G13`）**を解消しました。

- **メモリとサンドボックス境界**：アウトオブバンドのメタデータテーブル＋`PROT_NONE`ガードページ（`VirtualCage`）、`RETIRED_GEN = 0xFFFFFFFF`で永久失効（再利用不可）となる有限`u32`世代ハンドル＋実行時`TagRange`検査とホスト側の`zap()`、およびサンドボックス単位のソフト／ハードOOMクォータと決定論的なOOM障害注入を備えています。
- **実行中断とバッファ境界**：ロックフリーな`VuroStackGuard`の3段階の中断ラティス（束：`TerminateOnly < NoHeapWrites < AnyEffect`）、ネストした`TryFrame`を跨いで捕捉不能な`!Terminate`の伝播、借用中の`detach`/`resize`/`memory.grow`を拒否するレキシカル`lease(buf)`／`ExternalBufferLease`、さらにアトミック操作のみを強制する`SharedSlice<T>`を実装しています。
- **数値・JSON解析・同期・ハッシュ**：UBのない全域関数`DoubleToInt32`、全65,536ビットパターンで最近接偶数丸めを検証した`f64_to_f16`、`INT64_MIN / -1`による除算トラップ回避ガード、1万階層ネストDoSと孤立UTF-16サロゲートを遮断する深度上限付きの非再帰RFC 8259 JSONバリデータ、バケット衝突によるロストウェイクアップを排した公平な`FutexQueue`、およびプロセスシード付きSipHash-1-3（`kZeroHash = 27`）を実装しています。

形式検証は、保守性を損なう10万行規模のCompCert型マシンコード全証明をあえて避け、**TCB状態機械＋その1層上の`VuroHIR`翻訳検証**に焦点を絞っています（Lean 4コード全体は`6,953 LOC`に収まっています）。

- **証明済みLean 4公開定理`102`件**：**`VuroFormal`（18件）**＋**`VuroModel`（47件）**＋**`VuroHirTV`（37件）**のすべてが**`sorry`ゼロ・カスタム`axiom`ゼロ・`native_decide`ゼロ**で、`leanchecker`によるカーネル検証を通過しています。
- **`VuroHIR`翻訳検証（`VuroHirTV.hir_passes_sound`）**：デフォレステーション融合、64バイト整列の自動SoAレイアウト変換、および30ビットPerceus sticky FBIP再利用（`RC_STICKY = -0x4000_0000`）の健全性を証明しています。コンパイル済み検証バイナリ`vuro_hir_tv`は自己診断テスト`27/27`（正常系・不正改ざんウィットネス）をパスし、マイルストーン`M-006`ではドッグフーディング対象の7本すべての`.vuro`プログラムに対して**`19/19`件の実行時`TV_PASS`**を確認しています。
- **Lean 4駆動ロックステップMBT**：`vuro_model_oracle`と実際のRust/C実装をロックステップ実行し、`12,763`遷移（5シード合計`63,890`遷移）で**不一致`0`件**、**到達可能セル`89/89 (100.0%)`網羅**、**到達不能セルへの誤到達`0/27`**を達成しています。あわせてDDMIN反例縮小（65操作から4操作へ）、**45/45**ケースの3系統ビット一致（`Lean 4 == MLIR-20 ELF == Node v22 JS/Wasm`）、Linux x86_64上の**ASan/LSan/UBSan＋4スレッドTSanのエラーゼロ通過**を確認済みです（※検証環境にMiriは未導入のため、実測データには`not_installed_in_toolchain`と明記しています）。
- **実機で捕捉した不具合**：Bun 1.3.14での実機テストでは、JavaScriptCore N-APIの`FastTypedArray`実体化前に古いポインタが返る実際の不具合を発見しました。ロックステップMBTでは仕様と実装の境界ギャップ5件（Perceusの30ビットstickyガード領域、長さ0のリース、遅延`zap()`時の世代更新、DMAポイズニング用ビットマップ、ソフトクォータの`>=`/`>`境界）を検出し、さらにClang-20のUBSanで`w == 1`時のC11符号なし整数ラップアラウンドを捕捉しています。

---

## 適用範囲と制約、現在の成熟度、3階層の接続境界

### 現在の成熟度マトリクス（Wave 4——`Vuro v1.2`）

| レイヤ | 現時点で動作・実機検証済みの範囲 | 実装場所 | `v2.0`での拡張計画（[憲章](vurolang/ARCHITECTURE_CONSTITUTION.md)） |
| :--- | :--- | :--- | :--- |
| **`.vuro`言語（`v1.2`）** | 12種スカラ型（`u8..f64`, `f16`, `u8_clamped`）、ゼロ確保`Result<T,E>`＋`?`、`!Terminate`、`SharedSlice<T>`、レキシカル`lease`、`extern host/webidl/wit`、`@export(napi\|web\|faas)`、`@shader`、静的CSR `signal`/`derived`、30ビットPerceus sticky、オーバーフローしない`BoundsCheckShift` | `platform/{spec,frontend,hir,vuro_v12}/` | `monotonic enum`、Lean 4カバレッジ要件を自動生成する`spec machine`構文 |
| **3バックエンド構成と開発体験** | LLVM不要のC11フォールバック（`vuro run <0.1s`）、Pure Rust・LLVM不要のWasm32（`vuro-wasm`）、MLIR-20/LLVM-20ターボバックエンド、CUDA PTX/WGSL/SPIR-V直接出力（`vuro-shader-dogfood`）、`vuro-lsp-lite`＋TextMate文法 | `platform/{c11_backend,mlir_backend,lsp_lite}/`、`targets/{migrate/wasm_backend,parallel_gpu/shader_dogfood}/` | MLIR-20向けGPU/CPU自動チューニングとエディタ拡張パッケージング |
| **ランタイム・N-API・エッジ** | 外部依存ゼロのRust＋C11セキュリティ基盤（`libvuro_hardening.a`）、`.vuro`生成の`vuro_addon_vx.node`（Node/Bun 9/9パス）、単一コマンド起動のマルチテナントHTTP `vuro-edge-serve`、1万ノードのインタラクティブな`web_demo`（`index.html`） | `platform/{pal,runtime_mem,hardening}/`、`targets/cpu_io/edge_runner/`、`targets/migrate/web_demo/` | マルチノードのエッジクラスタスケジューラとWebIDL/WITバインディング拡充 |

### 3階層の安定した接続境界

| 階層 | 安定した接続境界 | `libv8.so`の有無 | 適した用途 |
| :--- | :--- | :---: | :--- |
| **第1層：サーバ／デスクトップ組み込み** | 公式Node-API v8（`.vuro`から直接生成する`.node`） | あり（Expressやnpmエコシステムをそのまま利用可能） | 既存のNode/Bun/Electronアプリへ組み込み、CPU時間の80〜95%を占める高負荷モジュール（コード全体の10〜20%）だけを置き換え |
| **第2層：現行ブラウザ組み込み** | Pure Rust Wasm32線形メモリ＋WebGPU `.wgsl`＋`.mjs`/`.d.ts` | あり（Blink DOMや各種Web APIをそのまま利用可能） | エディタ・地図・3D・ローカルAI・1万ノード規模のリアクティブUIなどの高負荷Webアプリで、重い計算をメインスレッドから分離 |
| **第3層：完全ネイティブ／エッジFaaS** | プロセス全体／`vuro-edge-serve`／`NativeVTable` C-ABI | **なし（`libv8.so`不使用）** | マルチテナントのエッジFaaSサンドボックス（100テナントで`2.28 MiB`）、独立サービス、CLIツール |

**よくある3つの疑問への率直な回答：**

- **`libvuro.so`を`libv8.so`にリネームして、ChromeやNodeの既存の`libv8.so`とそのまま差し替えられますか？**
  **できません。**`libv8.so`はV8内部のオブジェクトレイアウトやOilpan GC、1995年由来の動的JSセマンティクスに強く結びついた不安定な内部C++ ABI（`v8.h`）を公開しています。`v8.h`を再現しようとすれば、VUROが設計上あえて取り除いたトレーシングGCとシングルスレッド制約をそのまま再び背負い込むことになります。VUROはもう一段上の安定した境界（**N-API**、**Wasm＋WebGPU**、または**ネイティブプロセス／`NativeVTable`**）で接続する設計です。
- **3,000を超えるブラウザのWeb APIもすべて書き直したのですか？**
  **いいえ。アーキテクチャ憲章で「書き直さない」と明文化しています。**HTML5構文解析、CSSレイアウト、Blink DOM、HarfBuzz、Skia、WebRTC、メディアデコーダはホストブラウザに委ねます。VUROが提供するのは**宣言的な`WebIDL/WIT -> VURO`自動バインディング生成パイプライン**（3仕様・計28メソッドで1仕様あたり`0.08 ms`未満を検証済み）であり、各サブシステムの規模を厳格に10万行未満に抑えています。
- **JavaScriptのシングルスレッド問題は解決できますか？既存JSの移行コストは？**
  **シングルスレッドの壁は構造的に解消しています。**純粋エフェクトとSoAによるマルチコア並列実行はNodeシングルスレッド比`19.28x`、Node `worker_threads`比`7.54x`を達成し、TSanでもデータ競合ゼロを確認済みです。**既存JSコードは性質に応じて明確に切り分けます。**計算中心で厳格に型付けされたTypeScriptモジュールは`targets/migrate/ts_to_vuro/`（60/60ケース差分検証済み）で移行できますが、`eval`や`Proxy`、プロトタイプ改変に依存するレガシーコードは移行対象外とし、V8側に残す方針です。

---

## クイックスタートと再現手順

以下のコマンドはすべて自己完結しており、crates.ioの外部クレート、npmパッケージ、`node-gyp`、さらにはローカル実行用の2 GB規模のLLVM-20のインストールも一切不要です。前提環境は**Rust**（`cargo`）、**C11コンパイラ**（`cc`/`clang`）、**Node.js `v22+`**、および形式証明を再実行する場合のみ**Lean 4**（`elan`、`v4.34.0`）が必要です。

```bash
git clone https://github.com/weiyangzen/vuro.git
cd vuro

# 1. LLVM不要・0.1秒未満で実際の.vuro v1.2プログラムを実行（MLIR-20を自動検出し、未導入ならC11へフォールバック）
cargo build --manifest-path platform/c11_backend/Cargo.toml --release --bin vuro
./platform/c11_backend/target/release/vuro run platform/c11_backend/examples/hello_physics.vuro --backend auto

# 2. .vuro @export(napi)モジュールからvuro_addon_vx.nodeを直接生成（kernels.c・node-gyp不要）し、
#    Node.jsで9/9の等価性・安全性テストとマルチテナントエッジサンドボックス（悪意あるテナント攻撃3/3隔離）を検証
cargo build --manifest-path platform/hardening/Cargo.toml --release
cargo build --manifest-path targets/cpu_io/edge_runner/Cargo.toml --release --bin vuro-edge-serve
./targets/cpu_io/edge_runner/target/release/vuro-edge-serve build-napi \
  --vuro-dir targets/cpu_io/napi_plug/vuro_src --out-dir /tmp/vuro_napi_vuro
node targets/cpu_io/edge_runner/bench/verify_vuro_napi.mjs --addon /tmp/vuro_napi_vuro/vuro_addon_vx.node
./targets/cpu_io/edge_runner/target/release/vuro-edge-serve serve \
  targets/cpu_io/napi_plug/vuro_src/w3_json_edge.vuro --bind 127.0.0.1:0 --self-test

# 3. 1万ノードのscene_grid.vuroを同一ソースからPure Rust・LLVM不要のWasm32とネイティブC11へコンパイルし、CRC32のビット単位一致を確認
cargo build --manifest-path targets/migrate/wasm_backend/Cargo.toml --release --bin vuro-wasm
./targets/migrate/wasm_backend/target/release/vuro-wasm build \
  targets/migrate/web_demo/scene_grid.vuro --out-dir /tmp/vuro_web_demo_dist
./platform/c11_backend/target/release/vuro build \
  targets/migrate/web_demo/scene_grid.vuro --target native --backend c11 -o /tmp/scene_grid_native
node targets/migrate/web_demo/verify_demo.mjs \
  --dist /tmp/vuro_web_demo_dist --native-bin /tmp/scene_grid_native

# 4. .vuro @shaderカーネルからCUDA PTX＋WebGPU WGSL＋バイナリSPIR-Vを同時生成（nvcc・.cu不要）
cargo build --manifest-path targets/parallel_gpu/shader_dogfood/Cargo.toml --release --bin vuro-shader-dogfood
./targets/parallel_gpu/shader_dogfood/target/release/vuro-shader-dogfood compile \
  targets/parallel_gpu/shader_dogfood/vuro_src/w7_stencil_vsearch.vuro --out-dir /tmp/vuro_shader_out
ls -lh /tmp/vuro_shader_out

# 5. 全102件のLean 4公開定理を独立してカーネル検証＋VuroHIR翻訳検証器の自己テスト（要elan / Lean v4.34.0）
(cd formal && lake build && lake build vuro_hir_tv && lake env leanchecker VuroFormal && lake env leanchecker VuroModel && lake env leanchecker VuroHirTV)
./formal/.lake/build/bin/vuro_hir_tv --self-test
```

---

## アーキテクチャ憲章、言語ロードマップ（`vurolang/`）、設計ガバナンス

- **[アーキテクチャ憲章（Architecture Constitution）](vurolang/ARCHITECTURE_CONSTITUTION.md)**：VUROの設計指針となる7つの基本原則を明文化しています。焦点を絞った適用領域（Node/Bun/Web組み込み、マルチテナントエッジFaaS、形式検証可能なAIネイティブコア——1,500万行級の汎用ブラウザは作らない）、単一`.vuro`ソースのドッグフーディング、3バックエンド構成の実行基盤、AIエージェントによる記述を前提とした言語設計（90% AIネイティブ）＋人間向けの導入負荷の低いCLI/LSP、TCB＋`VuroHIR`翻訳検証に絞ったLean 4適用範囲、段階的なドッグフーディング検証、そして`< 5,000 LOC`単位のアトミックなデリバリです。
- **[言語設計の振り返り記録（`vurolang/`）](vurolang/README.md)**：7本のエンジニアリング振り返りレポートと[`v1.1 -> v2.0`ロードマップ](vurolang/06_after_M-005_wave3_synthesis.md)を収録しています。Sprint A（`v1.1`）・Sprint B（`v1.2`）に加え、Sprint Cの静的CSR `signal`/`derived`と統一された`@shader`までWave 4で実装を完了しています。
- **形式検証による設計ガバナンス（`34/34 [x]`、依存エッジ83本）**：5つの設計書（`docs/00_Master_Blueprint.md`〜`docs/04_Leaf_Migrate_Blueprint.md`）、境界分離ルール、および実測データ（`verify/waves/wave{2,3,4}_receipt.json`）は、Lean 4の形式証明[formal/StackCert.lean](formal/StackCert.lean)で検証されています。

## ライセンス

[Apache License, Version 2.0](LICENSE)のもとで公開しています。
