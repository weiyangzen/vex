# `src/numbers/conversions.h` — V8 Deep Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Primary Source**: `src/numbers/conversions.h` (paired with `src/numbers/conversions-inl.h`, `src/numbers/conversions.cc`)
- **Scope**: IEEE-754 binary64/32/16 bit conversions, ECMA-262/WebIDL numeric coercions, negative-zero/exact-int predicates, sandbox-bounded size extraction, and string↔number parsing/formatting.

## What

`src/numbers/conversions.h` defines V8's numeric boundary layer between IEEE-754 binary64 values, C/C++ fixed-width integers, half/single floats, tagged V8 `Number` (`Smi`/`HeapNumber`) objects, and decimal/radix string representations. It establishes three explicit contracts: (1) unchecked fast casts (`FastD2I`, `FastD2UI`, `FastI2D`, `FastUI2D`) separated from total, UB-free ECMAScript/WebIDL coercions (`FastD2IChecked`, `DoubleToInt32`, `DoubleToUint32`, `DoubleToFloat32`, `DoubleToFloat16`, `DoubleToInteger`, `DoubleToWebIDLInt64`); (2) bitwise exactness predicates (`IsMinusZero`, `IsSmiDouble`, `IsInt32Double`, `IsUint32Double`, `DoubleToUint32IfEqualToSelf`) and overflow/sandbox-checked size extractors (`TryNumberToSize`, `PositiveNumberToUint32/64`); and (3) allocation-free or fixed-buffer string↔number converters (`StringToDouble`, radix/BigInt literal parsers, `DoubleToStringView`, `DoubleToFixed/Exponential/Precision/RadixStringView`, `TryStringToDouble`, `IsSpecialIndex`).

## How

- Encode IEEE-754 binary64→binary16 bit boundaries and rounding addends as `constexpr uint64_t` masks (`kFP64SignMask`, `kFP64Infinity`, `kFP16InfinityAndNaNInfimum`, `kFP16DenormalThreshold`, `kFP64To16RoundingAddend`, `kFP64To16RebiasExponentAndRound`, `kFP64To16DenormalMagic`), using round-to-nearest-even magic addition for subnormals and `mant_odd` tie-breaking for normals while preserving sign bits — evidence: `src/numbers/conversions.h:28-62` and `src/numbers/conversions-inl.h:60-104`
- Split unchecked `FastD2I` (`DCHECK`ed `[INT_MIN, INT_MAX]`, UB outside) from total NaN-safe clamping `FastD2IChecked` using negated comparison `if (!(x >= INT_MIN)) return INT_MIN;` so IEEE-754 `NaN` comparisons evaluate false and deterministically trap to `INT_MIN` — evidence: `src/numbers/conversions.h:92-106`
- Implement `FastD2UI` without `lrint` (which fails for `>= 2^31`) by adding `k2Pow52 = 4503599627370496.0` to align the low 32 integer bits in the binary64 mantissa, extracting them endian-safely via `memcpy`, and returning `0x80000000u` for `|x| >= 2^52`, `±Inf`, or `NaN` — evidence: `src/numbers/conversions.h:108` and `src/numbers/conversions-inl.h:29-57`
- Implement ECMA-262 `ToInt32` (`DoubleToInt32`) with a fast `isfinite && [INT_MIN, INT_MAX]` path and a UB-free `base::Double` bit-decomposition fallback (`exponent <= -53` or `exponent > 31` → `0`; mask `(Significand() << exponent) & 0xFFFFFFFFul` prior to `d.Sign() * static_cast<int64_t>(bits)` to prevent `INT64_MIN` negation overflow), reusing it directly for `DoubleToUint32` and mirroring the `INT64_MIN` guard in `DoubleToWebIDLInt64` — evidence: `src/numbers/conversions.h:136-145` and `src/numbers/conversions-inl.h:138-186,332-334`
- Guard `DoubleToFloat32` against double-rounding/UB near `FLT_MAX`/`FLT_LOWEST` using explicit `kRoundingThreshold = ±3.4028235677973362e+38`, and normalize `-0.0` to `+0.0` in `DoubleToInteger` (`ToIntegerOrInfinity`) via `((x > 0) ? std::floor(x) : std::ceil(x)) + 0.0` — evidence: `src/numbers/conversions.h:125-133` and `src/numbers/conversions-inl.h:106-135`
- Detect negative zero bitwise via `base::bit_cast<int64_t>(value) == base::bit_cast<int64_t>(-0.0)` (`IsMinusZero`) so `IsSmiDouble`, `IsInt32Double`, and `IsUint32Double` reject `-0.0`, whereas `DoubleToUint32IfEqualToSelf` adds `2^52` and validates upper bits `0x43300000` (intentionally normalizing `-0.0` to `0u` for ECMA-262 array-length equality) — evidence: `src/numbers/conversions.h:226-251` and `src/numbers/conversions-inl.h:195-238`
- Prevent integer-to-double rounding overflow in `TryNumberToSize` by pre-casting `maxSize = static_cast<double>(std::numeric_limits<size_t>::max())` and comparing with strict `< maxSize` (never `<=`), plus enforcing `kMaxSafeBufferSizeForSandbox` under `V8_ENABLE_SANDBOX`, and use `if (!(value >= 1)) return 0;` in `PositiveNumberToUint32`/`PositiveNumberToUint64` to clamp NaNs and `< 1` to zero — evidence: `src/numbers/conversions.h:254-280` and `src/numbers/conversions-inl.h:250-330`
- Parse numeric strings through `ConversionFlag` (`NO_CONVERSION_FLAG`, `ALLOW_NON_DECIMAL_PREFIX`, `ALLOW_TRAILING_JUNK`) backed by `fast_float::from_chars_advanced` with `no_infnan` plus explicit case-sensitive `±Infinity` matching, format shortest round-trip decimals with `jkj::dragonbox::to_decimal` into statically bounded caller buffers (`kDoubleToStringMinBufferSize = 100`, `kDoubleToFixedMaxChars`, `kDoubleToRadixMaxChars = 2200`), and expose zero-allocation `TryStringToDouble` (max 23 chars) and round-trip `IsSpecialIndex` — evidence: `src/numbers/conversions.h:71-87,149-224,269-285` and `src/numbers/conversions.cc:841-943,1152-1217,1587-1645`

## Why

### Bit-Level `base::Double` Decomposition for `DoubleToInt32` Instead of Direct C++ Casts
- driver: In C/C++ and LLVM/MLIR (`arith.fptosi`), casting an out-of-range, infinite, or `NaN` `double` to `int32_t` is undefined behavior / poison, whereas ECMAScript `ToInt32` (bitwise `| 0`, shifts, typed arrays) requires total modulo-$2^{32}$ truncation mapping `NaN`, `±Inf`, and `±0.0` to `0`.
- alternatives: Relying on hardware `cvttsd2si` or `std::fmod(x, 2^32)` — worse: `cvttsd2si` returns `0x80000000` on overflow/NaN instead of modulo wrap, and `fmod` invokes expensive libm calls with subtle negative-zero/precision pitfalls.
- tradeoff: Introduces an explicit range check on the fast path (`isfinite && [INT_MIN, INT_MAX]`) plus a branchy bit-shift slow path (`base::Double::Exponent/Significand`) that must carefully mask to 32 bits before signed multiplication.
- significance: Defines the exact lowering contract VURO must emit for JS-compatible `| 0` / `ToInt32` and WebIDL integer coercions rather than emitting raw `arith.fptosi` poison.
- level: V (`src/numbers/conversions.h:135-145`, `src/numbers/conversions-inl.h:138-186`)

### Negated NaN-Trapping Predicates (`!(x >= bound)`) and Bitwise `IsMinusZero`
- driver: IEEE-754 unordered comparisons make every relational operator on `NaN` return `false`, and `+0.0 == -0.0` returns `true`, silently bypassing naive `<` guards or losing `-0.0` sign identity in `Object.is`, `1 / -0.0`, and Smi unboxing.
- alternatives: Writing `if (x < INT_MIN)` or `if (value == 0.0)` — worse: `NaN < INT_MIN` is `false` (letting `NaN` fall into UB `static_cast<int>`), and `value == 0.0` misclassifies `-0.0` as an integer `Smi(0)`, corrupting sign semantics.
- tradeoff: Requires discipline across every boundary predicate (`!(x >= INT_MIN)`, `!(value >= 1)`, `bit_cast<int64_t>` for `-0.0`, and `+ 0.0` canonicalization in `DoubleToInteger`), which is easy to break in hand-rolled code without mechanical verification.
- significance: Directly informs VURO's numeric predicates, float-to-int lowering, and `MIG-002` differential fuzz matrix against V8.
- level: V (`src/numbers/conversions.h:92-96,226-244`, `src/numbers/conversions-inl.h:129-135,195-208,257-289`)

### Strict `< static_cast<double>(size_t::max())` and Sandbox Caps in `TryNumberToSize`
- driver: On 64-bit platforms, `SIZE_MAX = 2^64 - 1` cannot be represented in binary64's 53-bit significand and rounds UP to `2^64` (`0x1p64`); a `<=` comparison permits `value == 2^64` to enter `static_cast<size_t>(value)`, causing UB or wrap-to-zero buffer allocation bugs.
- alternatives: Comparing `value <= std::numeric_limits<size_t>::max()` directly — worse: implicit conversion promotes `SIZE_MAX` to `2^64` and `<=` passes `2^64` straight into an undefined cast and potentially an undersized heap/sandbox buffer.
- tradeoff: Rejects the unrepresentable gap `[2^64 - 1024, 2^64 - 1]` and imposes a further compile-time `kMaxSafeBufferSizeForSandbox` cap when the V8 Sandbox is enabled.
- significance: Prevents classic 64-bit float-to-`usize` rounding-up vulnerabilities in VURO's `Arena`/`Table<T>` allocation APIs and C-ABI/Wasm memory bridges.
- level: V (`src/numbers/conversions.h:277-280`, `src/numbers/conversions-inl.h:291-330`)

### `fast_float` + `dragonbox` + Caller-Sized Static Buffers Over `libc` `strtod`/`snprintf`
- driver: ECMAScript mandates locale-independent, bit-exact round-trip decimal parsing/formatting (rejecting C's `"inf"`, `"nan"`, hex floats, and locale commas) at high throughput without heap allocations on hot paths.
- alternatives: Delegating to `std::strtod`/`snprintf` or heap-allocated `std::string` formatters — worse: locale-sensitive, slower by an order of magnitude, inconsistent across glibc/musl/MSVC/Darwin, and allocates per number.
- tradeoff: Bundles third-party `fast_float` and `dragonbox` tables and requires maintaining tight compile-time buffer-size upper bounds (`kDoubleToStringMinBufferSize = 100`, `kDoubleToRadixMaxChars = 2200`) plus explicit `±Infinity` side logic.
- significance: Sets the exact algorithmic bar for VURO's zero-allocation `vuro-codecs` float parser/serializer (`targets/cpu_io/codecs/src/simd_scan.rs`).
- level: V (`src/numbers/conversions.h:71-87,198-224`, `src/numbers/conversions.cc:881-943,1152-1217`)

## VURO Gap & Lean 4 Obligations

### Concrete Non-API Gaps Discovered in VURO
- **Missing UB-free `DoubleToInt32`/`Float16`/`DoubleToInteger` lowering (`platform/mlir_backend/src/types.rs:206-220`, `platform/hir/src/ir.rs:98-134`)**: `fmt_binary_inst` falls through float `BitOr`/`BitAnd`/`BitXor` to `arith.addf`, and VuroHIR lacks dedicated total `f64 → i32/u32` (modulo-$2^{32}$), `f64 → f16` (roundTiesToEven), and `-0.0`-normalizing `DoubleToInteger` ops; emitting raw LLVM `arith.fptosi` produces poison/UB on `NaN`, `±Inf`, or `|x| >= 2^31`.
- **Float parser/formatter precision & grammar bugs (`targets/cpu_io/codecs/src/simd_scan.rs:613-671`)**: `parse_f64_fast` accepts illegal JSON leading zeros (`007`) and returns `None` when exponent digits overflow `u64` (`1e99999999999999999999`) instead of overflowing to `±Inf` / underflowing to `±0.0`; `write_f64_fast` uses `(abs * scale + 0.5).floor() as u64`, suffering double-rounding, `u64` saturation on large magnitudes, dropped `-0.0` sign (`val != 0.0`), and no Dragonbox shortest-round-trip output.
- **Blind spot in V8 differential fuzzer (`targets/migrate/diff_fuzz/src/gen.rs:141-200`)**: `gen_float_control_flow` and `gen_int_control_flow` only synthesize dyadic finite floats and already-`i32` bitwise ops, leaving `-0.0`, `NaN`, `±Inf`, binary64 subnormals (`2^-1074..2^-1022`), `±2^31`, `±2^53`, and `DoubleToInt32` modulo wrap untested against V8.
- **Float-to-`usize` rounding guard**: VURO lacks a shared `try_f64_to_usize` enforcing strict `< (usize::MAX as f64)` and `!(x >= 0.0)` negation to avoid the `2^64` rounding-up trap.

### Lean 4 Proof Obligations (`formal/Specs/NumericsSoundness.lean`)
- `DoubleToInt32_Total_Mod2Pow32`: For every `b : BitVec 64` (including `NaN`, `±Inf`, `±0.0`, subnormals, `|x| >= 2^52`), `doubleToInt32 b` is total and equals `0` for non-finite/`|exp| > 31` or signed `((truncTowardZero x) mod 2^32)`.
- `MinusZero_Preservation_And_Normalization`: `isMinusZero (0x8000_0000_0000_0000) = true ∧ isMinusZero (0) = false`, `isInt32Double (-0.0) = false`, and `doubleToInteger (-0.0) = +0.0` (bit pattern `0`).
- `TryNumberToSize_StrictUpperBound`: If `tryNumberToSize b = some n`, then `b` is finite, non-negative, `toReal b < 2^64` (strict `<`), and `n ≤ kMaxSafeSize`.
- `DoubleToFloat16_RoundTiesToEven`: Bit-exact equivalence between V8's `kFP64To16DenormalMagic` / `kFP64To16RebiasExponentAndRound` bit-algorithm and IEEE-754-2019 binary16 roundTiesToEven across sign preservation (`-0.0 → 0x8000`), subnormal boundaries, overflow (`0x7C00`), and NaN quietening (`0x7E00`).
