# VEX — `Vex`言語＋`VexCore`エンジン

[English](README.md) ・ [简体中文](README.zh-CN.md) ・ **日本語**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Lean 4: 65 Theorems / 0 sorry](https://img.shields.io/badge/Lean_4-65_Theorems_%C2%B7_0_sorry-2ea44f.svg)](formal/Proofs/VexModel.lean)
[![State Coverage: 100%](https://img.shields.io/badge/Lean_4_MBT-89%2F89_Reachable_(100%25)-2ea44f.svg)](verify/formal_mbt/mbt_coverage_receipt.json)
[![Zero External Crates](https://img.shields.io/badge/Rust_Deps-0_External_Crates-informational.svg)](platform/hardening/Cargo.toml)

> **3D V-Cache搭載の16コアCPUとRTX 3090を2基積んだワークステーションが、1995年設計のシングルスレッド前提な動的オブジェクトグラフの待ち時間だけで実行時間の90%を費やすいわれはありません。**

**VEX**は、**AIネイティブ・ゼロGC・完全静的言語（`Vex`）**と、**疎結合なMLIR-20/LLVM-20/GPU/Wasm対応のヘテロジニアス実行エンジン（`VexCore`）**を協調設計したプロジェクトです。JavaScriptの動的ヒープに新しいJIT層を継ぎ足すのではなく、1995年の動的スクリプト由来の制約を設計段階から切り離しました。その分の設計コストを、列指向（SoA）メモリレイアウト、Lean 4で並列実行の安全性を証明した純粋エフェクト、有限ビット幅のサンドボックス状態機械、そしてNode.js・Bun・ブラウザへゼロコピーで組み込めるネイティブブリッジに集中的に投じています。

| 評価軸（Node.js `v22.14.0` V8との実測比較） | 実測結果 | 計測条件・実測データ |
| :--- | :---: | :--- |
| **ネイティブCPUレイテンシ**（6項目幾何平均：`W1, W3-W6_pool`） | **`22.70x`** | コールドスタート、I/O、SoA、SIMD、マルチコア（[実測データ](verify/waves/wave2_receipt.json)） |
| **100サンドボックスのメモリ密度**（`W2` Linux PSS） | **`159.11x`**（`6.21 MiB` vs `987.71 MiB`） | `/proc/smaps_rollup`によるPSS実測（[実測データ](targets/cpu_io/edge_pack/w1_w2_w4_receipt_sansha249.json)） |
| **GPUカーネルオフロード**（`W7`、RTX 3090 CUDA） | **`572.54x`**（カーネル実行時間：`0.146 ms` vs `83.46 ms`） | カーネル実行時間のみ。プロセス全体の実行時間は後述（[実測データ](targets/parallel_gpu/gpu_offload/w7_receipt_sansha249.json)） |
| **Node.js・Bun組み込み**（`vex-napi` `.node`） | **`8.00x〜24.14x`**（Bunでは**`35.56x`**） | ゼロコピーNode-API v8、`node-gyp`不要（[実測データ](targets/cpu_io/napi_plug/napi_receipt_sansha249.json)） |
| **ブラウザWasmシーンツリー**（`vex-web`、1万ノード） | **`11.15x`** vs JS VDOM（Web版とネイティブ版でCRC32一致） | V8 Wasm実機検証・WebIDL/WITコード生成（[実測データ](targets/migrate/web_plug/web_plug_receipt_sansha249.json)） |
| **Lean 4形式検証とロックステップMBT** | 証明済み定理**`65`**件・到達可能セル**`89/89 (100%)`**網羅 | `0 sorry`、ASan/UBSan/TSanすべてパス（[実測データ](verify/formal_mbt/mbt_coverage_receipt.json)） |

---

## `Vex`のコード例

トレーシングGCも、Rustの`'a`ライフタイム注釈も、実行時の隠しクラスもありません。すべての関数がシグネチャ上でエフェクトを明示し、`Table<T>`が構造体を64バイト整列の列指向（SoA：Struct-of-Arrays）配列として自動的に配置し、SIMD化可能なMLIR/LLVMループへ直接展開します。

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

この設計を支える4つの原則は次のとおりです。

1. **シンタックスシュガーを排した正規構文**：各構文要素を1つの正規形のみに限定し、モジュール依存を有向非巡回グラフ（DAG）に制限しています。エラーは構造化JSONの`fix_hint`付きで出力され、マルチコア並列コンパイルにも対応しています（32スレッドで100モジュール・`100,828 LOC`をDev `1.05 s`／Release `4.13 s`でビルド可能）。
2. **可変値セマンティクス（MVS）＋世代付きハンドル`Pool<T>`／`Handle<T>`**：C-ABI互換のフラットな値型構造体、明示的な`inout`排他検査、Perceusによるインプレース再利用（FBIP）、さらに上限`RETIRED_GEN = 0xFFFFFFFF`で永久に再利用不可（リタイア状態）となる32ビット世代付きハンドルを組み合わせ、ダングリングポインタとABA問題を構造的に防ぎます。
3. **代数的エフェクト束（ラティス：`pure <= io <= async`）**：互いに素な領域を扱う`effect(pure)`処理が任意のスレッドスケジューリング下で可換であることをLean 4の定理`VexFormal.pure_disjoint_commute`で証明しています。これにより、JavaScriptのシングルスレッドの壁を安全に突破できます。
4. **列指向`Table<T>`のデフォレステーション**：`.where`/`.update`/`.map`/`.sum`の連鎖を`VexHIR`上で単一パスのSIMDループへ融合し、中間ヒープ確保をゼロにします。

---

## アーキテクチャ全体像

```text
  .vxソース / .webidl・.witインターフェース定義
                 │
                 ▼
  ┌──────────────────────────────┐   32スレッドDAG並列Rustフロントエンド（外部クレート0）
  │  platform/frontend + spec    │   MVS排他検査・代数的エフェクト束・pre/post契約
  └──────────────┬───────────────┘
                 ▼
  ┌──────────────────────────────┐   デフォレステーション・自動SoA・Perceus FBIP再利用
  │       platform/hir           │   純粋計算の依存グラフ・厳密なIEEE-754等価保証
  └──────────────┬───────────────┘
                 ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │            疎結合なマルチバックエンド／組み込みブリッジ層            │
  │  MLIR-20 / LLVM-20（-O3、AVX-512、クロスOS） │  CUDA PTX / SPIR-V    │
  │  vex-napi（Node-API v8 .node、node-gyp不要） │ vex-web（.wasm/.wgsl）│
  └──────────────┬───────────────────────────────────────────────────────┘
                 ▼
  ┌──────────────────────────────┐   VirtualCage（PROT_NONE）・タグ付きハンドル・StackGuard
  │ platform/{pal,runtime_mem,   │   サンドボックスOOMクォータ・ExternalBufferLease・厳密JSON
  │          hardening}          │   公平なFutexQueue・シード付きSipHash-1-3
  └──────────────┬───────────────┘
                 ▼
  ┌──────────────────────────────┐   Lean 4：VexFormal＋VexModel（65定理、0 sorry）
  │   formal/ + verify/          │   ロックステップMBT（89/89 = 100%セル）・ASan/UBSan/TSan
  └──────────────────────────────┘
```

| ディレクトリ | 役割 | 主な構成要素 |
| :--- | :--- | :--- |
| [platform/](platform/) | 言語・エンジン共通基盤 | `spec/`、`pal/`、`runtime_mem/`、`hardening/`、`frontend/`、`hir/`、`mlir_backend/` |
| [targets/cpu_io/](targets/cpu_io/) | CPU・I/OとNode/Bunブリッジ | `io_runtime/`（`io_uring`/DST）、`codecs/`（SIMD JSON/BLAKE3）、`edge_pack/`、`ffi_wasm/`、`napi_plug/` |
| [targets/parallel_gpu/](targets/parallel_gpu/) | マルチコア並列・GPUオフロード | `multicore/`（M:Nワークスティーリング）、`simd_tiling/`、`gpu_offload/`（CUDA PTX/SPIR-V） |
| [targets/migrate/](targets/migrate/) | 移行・クロスOS配布・Web層 | `ts_to_vex/`、`diff_fuzz/`（60/60一致）、`cross_dist/`（8ターゲット）、`web_plug/`（WebIDL/WIT＋Wasm/WGSL） |
| [formal/](formal/) | Lean 4証明とリファレンスモデル | `VexFormal`（18定理）、`VexModel`（47定理）、`coverage_obligations.json`、`StackCert.lean` |
| [verify/](verify/) | 仕様を固定したベンチマークと形式MBT | `W1`〜`W8`計測ハーネス、`formal_mbt/`（100% Lean駆動カバレッジ＋サニタイザ）、`gates/`、`waves/` |
| [vexlang/](vexlang/) | 言語設計の振り返り記録 | 7本のエンジニアリング振り返りレポート＋総索引（`Vex v1.1 -> v2.0`ロードマップ） |

リポジトリ全体は**64,426行のコアコード**（Rust/C11/Lean 4/MLIR/JS＋Wasm/WebIDL＋WIT）で構成されており、**crates.ioの外部クレート・npmパッケージ・`node-gyp`はいずれもゼロ**です。

---

## ベンチマーク：ネイティブ、Node/Bun組み込み、ブラウザWasm

すべての時間計測は**AMD Ryzen 9 9950X3D2**（16コア32スレッド、192 MiB L3 3D V-Cache、AVX-512）＋**NVIDIA RTX 3090 × 2**環境で、仕様を固定した評価規約[docs/oracle_contract.md](docs/oracle_contract.md)に基づくペア比較（**`ABBA/BAAB`**順、有効ペア`N = 7`、ウォームアップ除外、95%ブートストラップ信頼区間）として実施しています。比較対象は固定バージョンの**Node.js `v22.14.0`（V8）**および**Bun `1.3.14`（JSC）**です。`.vx`コンパイラ生成物と手書きランタイム／ブリッジのプロトタイプを明確に区別できるよう、各表に統計量（平均値・中央値）と実行パスを明記しています。

### 1. ネイティブ`VexCore`の包括ベンチマーク（`W1`〜`W8`）

| ワークロード | V8（`Node v22.14.0`・平均） | `VexCore`（平均） | 幾何平均倍率（95% CI） | 実行パス・計測条件 |
| :--- | ---: | ---: | :---: | :--- |
| **`W1`** コールドスタート（`200`回起動） | `2,288.4 ms`（`11.44 ms/回`） | `62.5 ms`（`0.313 ms/回`） | **`36.59x`** `[36.01x, 37.18x]` | デッドコード除去済みAOT ELF（`edge_pack`プロトタイプ） |
| **`W2`** 100サンドボックスのメモリ（`PSS`） | `987.71 MiB`（`1,011,419 KiB`） | `6.21 MiB`（`6,357 KiB`） | **`159.11x`** `[158.88x, 159.35x]` | 100並列インスタンスの`/proc/smaps_rollup` PSS実測（1,000並列換算：`9,876 MiB` vs `61.95 MiB`） |
| **`W3`** ゼロコピーHTTP/JSON I/O | `49.75 ms` | `3.63 ms` | **`13.72x`** `[12.91x, 14.58x]` | スキーマ特化Rust SIMDコーデック＋`io_uring` |
| **`W4`** ECS/SoA物理演算 | `157.50 ms` | `3.42 ms` | **`46.18x`** `[42.92x, 49.69x]` | `.vx` -> `VexHIR` -> MLIR-20/LLVM-20 AOTバイナリ |
| **`W5`** UTF-8検証＋BLAKE3ハッシュ走査 | `1,063.34 ms` | `26.23 ms` | **`40.57x`** `[39.07x, 42.13x]` | AVX-512 SIMD走査パイプライン（`codecs` Rust/SIMD） |
| **`W6`** マルチコア・グラフ走査（vs V8シングルスレッド） | `154.42 ms` | `8.01 ms` | **`19.28x`** `[18.57x, 20.03x]` | M:Nワークスティーリング。96 MiB L3ルーフラインの87%に到達（[L-001](canon/lessons.tsv)） |
| **`W6_pool`** マルチコア（vs `worker_threads`） | `63.75 ms` | `8.46 ms` | **`7.54x`** `[6.94x, 8.20x]` | Isolate間コピーなし、GCのSTW停止なし |
| **`W7`** GPUカーネルオフロード（RTX 3090） | `83.46 ms` | `0.146 ms`（カーネル実行時間） | **`572.54x`** `[566.66x, 578.47x]` | `nvcc`コンパイルのCUDAプロトタイプ（`w7_cuda.cu`）、カーネル実行時間のみ（CUDAコンテキスト初期化込みのプロセス全体時間`wall_ms`は`191.7 ms` vs Node `178.3 ms`）。別途`saxpy_kernel.vx`で`MLIR-20 -> PTX`変換を検証 |
| **`W8`** 10万行セルフコンパイル（`100,828 LOC`） | — | Dev `1.05 s` / Rel `4.13 s` | **PASS**（上限`1.31 s` / `4.48 s`） | `vex`フロントエンド／HIR／MLIR出力（100モジュール、5,800関数、32スレッド） |

- **CPUレイテンシ6項目の幾何平均（`W1, W3, W4, W5, W6, W6_pool`）**：Node.js v22比で**`22.70x`**です（`W2` PSS比および`W7` GPUカーネルを含む8項目複合幾何平均は`43.34x`）。
- **V8差分ファジング**（`targets/migrate/diff_fuzz/`）：**60/60**ケース完全一致を確認しています（中央値`12.28x`、SoAパイプライン幾何平均`41.40x`）。

### 2. Node.js／Bun向けゼロコピー組み込み（`vex-napi`）

手動で最適化したC11 AVX-512カーネル（`targets/cpu_io/napi_plug/src/kernels.c`）とRust製`libvex_hardening.a`をリンクして`vex_addon.node`を直接生成します（`node-gyp`および外部N-APIヘッダ不要）。ホストプロセス内のV8/JSC `TypedArray`バッキングストアをゼロコピーでそのまま処理します。

| ワークロード | Node v22 JS（中央値） | `vex-napi`（中央値） | Node v22幾何平均（95% CI） | Bun 1.3.14幾何平均 | 等価性・スループット |
| :--- | ---: | ---: | :---: | :---: | :--- |
| **`W4_napi`**（65,536剛体 × 50ステップ） | `10.18 ms` | `1.27 ms` | **`8.00x`** `[7.99x, 8.01x]` | **`7.91x`** | `Object.is`レベルでビット単位一致、AVX-512の8レーンをフル活用 |
| **`W5_napi`**（16 MiB UTF-8＋SipHash-1-3） | `185.18 ms` | `7.88 ms` | **`24.14x`** `[23.40x, 24.90x]` | **`35.56x`** | Node `2,030.5 MiB/s` / Bun `1,957.6 MiB/s` |
| **`W3_json_napi`**（正常400バッチ＋DoS 10件） | `12.56 ms` | `4.89 ms` | **`2.59x`** `[2.57x, 2.61x]` | **`2.40x`** | 厳密RFC 8259検証（`1,365 MiB/s`）。V8の`JSON.parse`より**`3.06x`**高速（※VEX側は構文検証＋1万階層DoS遮断のみ、V8側はJSオブジェクトツリー構築込み） |

### 3. 現行ブラウザ・将来の独自ブラウザ向けWeb層（`vex-web`）

外部依存ゼロのRust製Wasm32バイトコード生成器（プロトタイプ：`targets/migrate/web_plug/src/wasm_emit.rs`）により、デッドコード除去済みの`1,480`バイトの`.wasm`（DevToolsプロファイリング用の`211`バイトの`name`カスタムセクション付き）、`.wgsl` WebGPUコンピュートシェーダ、ゼロGCのリアクティブ`Signal<T>`／SoAシーンツリーを生成します。

| ワークロード（Node v22 V8 Wasm実測） | JSベースライン（中央値 / 平均） | `vex-web` `.wasm`（中央値 / 平均） | 幾何平均倍率（95% CI） | ネイティブ一致検証 |
| :--- | ---: | ---: | :---: | :--- |
| **`reactive_scene_tick`**（1万ノード × 200フレーム、vs JSオブジェクト/VDOM） | `29.66 ms` / `29.63 ms` | `2.65 ms` / `2.66 ms` | **`11.15x`** `[10.84x, 11.46x]` | `--target native` C-ABIと`CRC32`ビット単位一致 |
| **`reactive_scene_tick`**（vs手書きJS TypedArray SoA） | `5.01 ms` / `5.36 ms` | `2.65 ms` / `2.66 ms` | **`2.00x`** `[1.82x, 2.21x]` | リアクティブ更新中のヒープ確保0回 |
| **`step_bodies_soa`**（10万剛体 × 20ステップ、vs JS AoS / SoA） | `6.74 ms` / `8.14 ms`（AoS）・`7.44 ms` / `7.96 ms`（SoA） | `4.51 ms` / `4.54 ms` | **`1.73x`** / **`1.74x`** | 誤差`0` ULP（※JS AoSの前半2ペアは初期JITウォームアップの揺らぎを含む） |

---

## ベンチマークの数字は盛れても、V8深部の落とし穴は塞ぎ切れない

ランタイム実装で本当に難しいのはベンチマークの数字ではなく、**成熟したエンジンの深部に潜む、API仕様には現れないセキュリティ要件と状態機械の不変条件**です。本プロジェクトでは固定コミット`v8/v8@b280bda3`の**主要ソース16ファイルを1行ずつ監査**し（追跡可能な`path:line`参照600件超、詳細は[docs/learn/v8_gap_matrix.md](docs/learn/v8_gap_matrix.md)）、**13の具体的なギャップ（`G01`〜`G13`）**を特定して解消しました。

- **メモリとサンドボックス境界**：テナント側のバッファアンダーフローによる改ざんリスクがある`user_addr - 64`のインラインヘッダを廃し、アウトオブバンドのメタデータテーブル＋前後`PROT_NONE`ガードページ（`VirtualCage`）へ移行しました。有限32ビット世代ハンドルは`RETIRED_GEN = 0xFFFFFFFF`で永久リタイア（再利用不可）とし、実行時`TagRange`検査とホスト側からの`zap()`による即時失効を備えています。また、OOM時にpanicでホストを巻き込まないよう、サンドボックス単位のソフト／ハードクォータに従って構造化エラーを返す設計とし、決定論的なOOM障害注入も備えています。
- **実行中断とバッファリース**：ロックフリーな`VexStackGuard`の3段階の中断ラティス（`TerminateOnly < NoHeapWrites < AnyEffect`）と、ネストした`TryFrame`でも握りつぶせない強制終了の伝播を導入しました。`ExternalBufferLease`はリース解放前の`detach`/`resize`/`WasmMemory.grow`を拒否し、`SharedArrayBuffer`にはアトミック操作のみを許可して非アトミックな`&mut`アクセスによるデータ競合（UB）を防止しています。
- **数値・JSON解析・同期・ハッシュ**：UBのない全関数`DoubleToInt32`（`mod 2^32`）、全65,536ビットパターンで最近接偶数丸めを検証した`f64_to_f16`、`INT64_MIN / -1`のトラップ保護を備えています。さらに、再帰を使わず深度に上限を設けたRFC 8259 JSONバリデータで1万階層ネストDoSと孤立したUTF-16サロゲートを遮断し、アドレス単位で公平に待機する`FutexQueue`でハッシュバケット衝突によるロストウェイクアップを排除し、プロセスごとの乱数シード付きSipHash-1-3（`kZeroHash = 27`）でハッシュ衝突DoSを防いでいます。

中核となる5つの状態機械（`PoolU32`、`PerceusI32`、`IoReactor`、`SandboxLease`、`VexCoreSem`）をすべて**Lean 4**で形式化・証明しました。

- **証明済み定理65件**（`VexFormal` 18件＋`VexModel` 47件）：**`sorry`ゼロ、カスタム`axiom`ゼロ、`native_decide`ゼロ**で、`leanchecker`によるカーネル検証を通過しています。
- **116個の検証対象セル（カバレッジ要件）**：証明済みのLean 4実行バイナリ`vex_model_oracle`から自動出力しており、**89個が到達可能**、**27個が数学的に到達不能と証明済み**です。
- **Lean 4駆動のロックステップMBT**：Lean 4オラクルと実際のRust/C実装をロックステップで同期実行し、`12,763`遷移（5シード合計`63,890`遷移）で**不一致0件**、**到達可能セル`89/89 (100.0%)`完全網羅**、**到達不能セルの誤到達`0/27`**を確認しています。DDMINによる反例の自動縮小（65操作から4操作へ）、**45/45**ケースでの3系統ビット一致（`Lean 4 == MLIR-20ネイティブELF == Node v22 V8 JS/Wasm`）、さらにLinux x86_64上での**ASan/LSan/UBSanおよび4スレッドTSanのエラーゼロ通過**も確認済みです（※検証環境のツールチェーンにMiriは未導入のため、実測データにも`not_installed_in_toolchain`としてそのまま記載しています）。
- **実機で捕捉した不具合**：Bun 1.3.14での実機検証では、JavaScriptCoreのN-APIにおいて`FastTypedArray`の実体化前にダングリング状態の旧ポインタが返る実際の不具合を発見しました（VEX側でポインタ包含範囲を再照合することで回避済み）。ロックステップMBTでも、Perceusの30ビットsticky保護帯、長さ0バッファのリース処理、`zap()`時の世代遅延インクリメント、DMAポイズニング・ビットマップ、`w == 1`時のC11 UBSanによる符号なし整数ラップアラウンドという5件の仕様・実装間の境界ギャップを検出しています。

---

## 適用範囲と制約、現在の成熟度、3階層の接続境界

### 現在の成熟度マトリクス

| レイヤ | 現時点で動作する範囲 | 実装場所 | `v1.1 -> v2.0`での拡張計画（[vexlang/](vexlang/README.md)） |
| :--- | :--- | :--- | :--- |
| **`.vx`言語（`v1.0`）** | `i32/i64/u32/u64/f32/f64/bool/str`、C-ABI `struct`、`Table<T>`パイプライン、`Pool<T>/Handle<T>`、`Option<T>`、`effect(pure\|io\|async)`、`pre/post` -> MLIR-20/LLVM-20 | `platform/{spec,frontend,hir,mlir_backend}/` | `u8/i16/f16`、`Result<T, E>`＋`?`、`SharedSlice<T>`、`lease(buf)`、`extern webidl/wit`、`@export(napi\|web)`、`signal/derived`、`@shader` |
| **ランタイム・セキュリティ強化** | 外部依存ゼロのRust＋C11 ABI（`VirtualCage`、`TaggedHandle`、`VexStackGuard`、`SandboxQuota`、`ExternalBufferLease`、UBのない全関数数値演算、厳密JSON、`FutexQueue`、SipHash-1-3） | `platform/{pal,runtime_mem,hardening}/` | 各種ガードを`.vx`コンパイラのコード生成へ直接統合 |
| **組み込み・Webブリッジ** | 動作する`vex-napi` `.node`アドオン（C11＋Rust）、`vex-web` Wasm/WGSLバンドラ、WebIDL/WITからの4種成果物コード生成（3仕様で検証済み） | `targets/cpu_io/napi_plug/`、`targets/migrate/web_plug/` | `.vx`ソース注釈から`.node`/`.wasm`/`.wgsl`を直接出力 |

### 3階層の安定した接続境界

| 階層 | 安定した接続境界 | `libv8.so`の有無 | 適した用途 |
| :--- | :--- | :---: | :--- |
| **第1層：サーバ／デスクトップ組み込み（`vex-napi`）** | 公式Node-API v8（`.node`） | あり（Express・npmエコシステムを継続実行） | 既存のNode/Bun/Electronアプリへ組み込み、CPU時間の80〜95%を占める高負荷モジュール（コード全体の10〜20%）だけを置き換え |
| **第2層：現行ブラウザ組み込み（`vex-web`）** | Wasm32線形メモリ＋WebGPU `.wgsl`＋`.mjs`/`.d.ts` | あり（Blink DOM・各種Web APIを継続実行） | エディタ・地図・3D・ローカルAI・大規模なリアクティブUIなど、重い計算とレイアウトをメインスレッドから分離 |
| **第3層：完全ネイティブ／将来の独自ブラウザ（`VexCore`）** | プロセス全体／ネイティブ`NativeVTable` C-ABI境界 | **なし（`libv8.so`ゼロ）** | 独立した高スループットサービス、エッジFaaSサンドボックス、CLIツール、将来のネイティブVEXブラウザ |

**よくある3つの疑問への率直な回答：**

- **`libvex.so`を`libv8.so`にリネームして、ChromeやNodeの既存ライブラリとそのまま差し替えられますか？**
  **できません。**`libv8.so`はV8内部のオブジェクトヘッダ配置やOilpan GC、1995年由来の動的JSセマンティクスに強く結びついた不安定なC++ ABI（`v8.h`）を公開しています。`v8.h`を再現しようとすれば、VEXが設計上あえて取り除いたトレーシングGCとシングルスレッド制約をそのまま再び背負い込むことになります。VEXはもう一段上の安定した境界（**N-API**、**Wasm＋WebGPU**、または**ネイティブプロセス／`NativeVTable`**）で接続する設計です。
- **3,000を超えるブラウザのWeb APIもすべて書き直したのですか？**
  **いいえ。**HTML5構文解析、CSSレイアウト、Blink DOM、HarfBuzz、Skia、WebRTC、メディアデコーダといった1,500万行規模のブラウザ基盤は、現行ブラウザ（または将来の独自ブラウザが接続する専用ネイティブ基盤）に委ねています。現時点で提供しているのは、**宣言的な`WebIDL/WIT -> VEX`自動バインディング生成パイプライン**（[bindgen.rs](targets/migrate/web_plug/src/bindgen.rs)）です。`dom_scene.webidl`・`fetch_streams.webidl`・`webgpu_compute.wit`の3仕様（計28メソッド）で動作を検証しており、1仕様あたり`0.08 ms`未満で型付き`.vx`、ブラウザ用`.mjs`/`.d.ts`、C11 `-Werror`を通過する`NativeVTable`ヘッダ、`sorry`なしのLean 4形式契約を同時出力します。
- **JavaScriptのシングルスレッド問題は解決できますか？既存JSの移行コストは？**
  **シングルスレッドの壁は構造的に解消しています。**純粋エフェクトとSoAによるマルチコア並列実行はNodeシングルスレッド比`19.28x`、Node `worker_threads`比`7.54x`を達成し、TSanでもデータ競合ゼロを確認済みです。**既存JSコードは性質に応じて明確に切り分けます。**計算中心で型厳格なTypeScriptモジュールは`targets/migrate/ts_to_vex/`（60/60ケース差分検証済み）を用いて移行できますが、`eval`や`Proxy`、プロトタイプ改変に依存するレガシーコードは移行対象外とし、そのままV8側に残す方針です。

---

## クイックスタートと再現手順

以下のコマンドはすべて自己完結しており、crates.ioの外部クレート、npmパッケージ、環境依存の非公開スクリプトを一切使いません。前提環境は**Rust**（`cargo`）、**C11コンパイラ**（`cc`/`clang`）、**Node.js `v22+`**、および形式証明を再実行する場合のみ**Lean 4**（`elan`、`v4.34.0`）です。

```bash
git clone https://github.com/weiyangzen/vex.git
cd vex

# 1. 実際の.vxソースをVEXフロントエンド・VexHIR経由で型付きMLIR-20へコンパイル
cargo build --manifest-path platform/mlir_backend/Cargo.toml --release --bin vex
./platform/mlir_backend/target/release/vex emit-mlir platform/mlir_backend/examples/w4_kernel.vx -o /tmp/w4.mlir
head -n 25 /tmp/w4.mlir

# 2. 外部依存ゼロのランタイムセキュリティ強化スイートを実行（Rust単体＋敵対的テスト＋C11 -Werror ABI）
cargo build --manifest-path platform/hardening/Cargo.toml --release
cargo test  --manifest-path platform/hardening/Cargo.toml --release
cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -Iplatform/hardening/include platform/hardening/tests/c_abi_smoke.c \
  platform/hardening/target/release/libvex_hardening.a -lpthread -ldl -lm -o /tmp/c_abi_smoke
/tmp/c_abi_smoke

# 3. ゼロコピーNode-API v8アドオンをビルドしNode.js上で実機検証（node-gyp不要）
node targets/cpu_io/napi_plug/tools/vex-napi.mjs build
node targets/cpu_io/napi_plug/tests/napi_test.mjs

# 4. vex-webをビルド・検証（WebIDL/WITコード生成＋Wasm/WGSL＋V8 WasmとネイティブCRC32一致）
cargo build --manifest-path targets/migrate/web_plug/Cargo.toml --release --bin vex-web
cargo test  --manifest-path targets/migrate/web_plug/Cargo.toml --release
./targets/migrate/web_plug/target/release/vex-web bundle --out-dir /tmp/vex_web_dist
./targets/migrate/web_plug/target/release/vex-web bindgen --all-specs targets/migrate/web_plug/specs --out-dir /tmp/vex_web_bindgen
node targets/migrate/web_plug/tests/web_plug_test.mjs --verify \
  --dist /tmp/vex_web_dist --bindgen-dir /tmp/vex_web_bindgen \
  --vex-web-bin ./targets/migrate/web_plug/target/release/vex-web

# 5. 全65件のLean 4形式定理を単体でカーネル検証（要elan / Lean v4.34.0）
(cd formal && lake build && lake env leanchecker VexFormal && lake env leanchecker VexModel)
```

---

## 言語仕様の進化ロードマップ（`vexlang/`）と設計ガバナンス

`VexCore`の実装と検証を通じて、低レイヤの安全性と性能の知見から導き出した**`Vex`言語自体の改善提案**を7本の振り返りレポート＋総索引として**[vexlang/](vexlang/README.md)**にまとめています。

- **[総合ロードマップ（`v1.1 -> v2.0`）](vexlang/06_after_M-005_wave3_synthesis.md)**：ROI上位10件の言語拡張を3段階のSprintに整理しています。
  - **Sprint A（`v1.1`）**：12種のスカラ型の拡充（`u8/i8/u16/i16/f16/u8_clamped`を追加）、ヒープ確保ゼロの`Result<T, E>`＋`?`、減算・右シフトによるオーバーフローしないスライス境界検査、`errno`非依存＋`no_fma`によるエンジン間ビット一致、30ビットPerceus sticky保護帯の統一
  - **Sprint B（`v1.2`）**：ファーストクラスの`extern host fn`・`extern webidl/wit`、JSC/V8ポインタ再照合と`O(k²)`の`noalias`ガードを自動生成する`@export(napi | web)`、レキシカル`lease(buf)`、`SharedSlice<T>`、捕捉不能な`!Terminate`エフェクト、および`effect(pure)`に基づくセーフポイント／`memory.grow`検査の自動ループ外移動（ホイスト）・除去
  - **Sprint C（`v2.0`）**：フラットなCSRダーティビットセットへ展開される宣言的`signal`/`derived`、統一された`@shader(workgroup = N)`（WGSL/PTX/SPIR-V）、`monotonic enum`、そしてLean 4カバレッジ要件を自動出力する`spec machine`構文
- **設計ガバナンス**：本リポジトリの5つのアーキテクチャ設計書（`docs/00_Master_Blueprint.md`〜`docs/04_Leaf_Migrate_Blueprint.md`）、境界分離、および実測データ（`verify/waves/wave2_receipt.json`、`verify/waves/wave3_receipt.json`）は、Lean 4の形式証明[formal/StackCert.lean](formal/StackCert.lean)によって検証されています。

## ライセンス

[Apache License, Version 2.0](LICENSE)のもとで公開しています。
