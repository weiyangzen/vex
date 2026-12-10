# V8 `include/v8-typed-array.h` — 1:1 Deep Learn Note (`depth=why`)

## What

- **source_path**: `include/v8-typed-array.h` (`https://github.com/v8/v8`, 369 LOC, sha256 `94d980d2777d2a26851b839071785663cdbc18fe6e3fdca26f356561b58b50fb`)
- **source_sha**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Purpose**: Public C++ hierarchy for ECMAScript's 12 concrete `TypedArray` views (`Uint8Array`, `Uint8ClampedArray`, `Int8Array`, `Uint16Array`, `Int16Array`, `Uint32Array`, `Int32Array`, `Float16Array`, `Float32Array`, `Float64Array`, `BigInt64Array`, `BigUint64Array`) projecting element-typed slices onto an `ArrayBufferBase` (`ArrayBuffer` or `SharedArrayBuffer`).
- **Entry Points**: Abstract base `TypedArray : public ArrayBufferView` (`:21-50`: `kMaxByteLength`, `Length()`, `Cast()`), 12 concrete `New(Local<ArrayBufferBase>, size_t byte_offset, size_t length)` constructors (`:64,97,123,149,175,201,227,249,275,301,327,353`), `Uint8Array::MaybeNew(Isolate*, std::span<const uint8_t>)` (`:71-72`), and per-type `Cast(Value*)` helpers (`:73-78,...,355-360`).
- **State & Data Model**: Inherits `ArrayBufferView` (`GetBuffer`, `ByteOffset`, `ByteLength`, `CopyContents`, `GetContents`, `HasBuffer`) and overlays an element stride `w ∈ {1, 2, 4, 8}` bytes with compile-time element cap `kMaxLength = TypedArray::kMaxByteLength / sizeof(ElemT)`. All 12 constructors accept `Local<ArrayBufferBase>`, meaning any typed array can alias either an unshared (detachable/resizable/immutable) `ArrayBuffer` or a concurrently mutated `SharedArrayBuffer`.
- **Invariants**:
  1. `TypedArray::kMaxByteLength == ArrayBuffer::kMaxByteLength` and under `V8_ENABLE_SANDBOX` statically `<= internal::kMaxSafeBufferSizeForSandbox` (`:27-32`).
  2. For every subclass, `kMaxLength = kMaxByteLength / sizeof(ElemT)` prevents `length * sizeof(ElemT)` from overflowing `kMaxByteLength` (`:60-62,...,349-351`; note `Float16Array` uses `sizeof(uint16_t)` without a `static_assert` at `:246-247`).
  3. `New(array_buffer, byte_offset, length)` mixes units: `byte_offset` is in **bytes** while `length` is in **elements** (`:35-38,64-65`); element alignment (`byte_offset % sizeof(ElemT) == 0`) and `byte_offset + length * sizeof(ElemT) <= buffer.ByteLength()` are runtime-enforced rather than type-enforced.
  4. `Cast(Value*)` only invokes `CheckCast(value)` when `V8_ENABLE_CHECKS` is defined (`:40-45,73-78,...,355-360`); in unchecked release builds it degrades to an unchecked `static_cast`.
- **VURO Gap Classification**: `GAP-CLOSE-NOW` (`PLT-009`, `CIO-005`: full 12-variant typed-view ABI bridge with release-mode tag/alignment/overflow checks, `Float16` binary16, and `Uint8Clamped` saturating round-half-to-even semantics); `GAP-LEAN4-OBLIGATION` (`PLT-008`: finite-width alignment + overflow-free element-to-byte indexing proof and IEEE/clamped edge semantics); `GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`: `%TypedArray%.prototype` JS methods, species, ES2025 base64/hex helpers).

## How

- Tie `TypedArray::kMaxByteLength` directly to `ArrayBuffer::kMaxByteLength` and enforce sandbox safety at compile time with `static_assert(kMaxByteLength <= kMaxSafeBufferSizeForSandbox)` under `V8_ENABLE_SANDBOX` — evidence: `include/v8-typed-array.h:27-32`
- Derive per-subclass `kMaxLength` as `TypedArray::kMaxByteLength / sizeof(ElemT)` with `static_assert` size checks across 1-, 2-, 4-, and 8-byte scalar types (`uint8_t`, `int8_t`, `uint16_t`, `int16_t`, `uint32_t`, `int32_t`, `float`, `double`, `int64_t`, `uint64_t`) — evidence: `include/v8-typed-array.h:60-62,93-95,119-121,145-147,171-173,197-199,223-225,246-247,271-273,297-299,323-325,349-351`
- Accept `Local<ArrayBufferBase>` uniformly across all 12 `New(array_buffer, byte_offset, length)` factories so a single API handles both `ArrayBuffer` and `SharedArrayBuffer` backing stores — evidence: `include/v8-typed-array.h:64-65,97-98,123-124,149-150,175-176,201-202,227-228,249-250,275-276,301-302,327-328,353-354`
- Expose a fallible copy-constructing fast path `Uint8Array::MaybeNew(Isolate*, std::span<const uint8_t>)` returning an empty `MaybeLocal` when `data.size() > kMaxLength` or backing allocation fails — evidence: `include/v8-typed-array.h:66-72`
- Guard every `Cast(Value*)` downcast behind `#ifdef V8_ENABLE_CHECKS CheckCast(value)` while keeping constructors private so embedders cannot instantiate typed array wrappers on the C++ stack — evidence: `include/v8-typed-array.h:40-49,73-82,251-260,355-364`
- Represent `Float16Array` using `sizeof(uint16_t)` element stride in C++ (because standard C++ lacks a universal native binary16 scalar across all ABIs) while preserving 2-byte storage layout — evidence: `include/v8-typed-array.h:244-261`

## Why

### Compile-Time Element-Width `kMaxLength` Bounds Coupled to Sandbox Limit
- driver: Integer overflow in `length * sizeof(ElemT)` when indexing `Uint32Array`/`Float64Array`/`BigInt64Array` is a classic source of out-of-bounds reads/writes and sandbox escapes.
- alternatives: Checking only raw element count against a single global `kMaxLength` or deferring overflow checks to each indexing site — worse: allows `length * 8` to exceed sandbox address-space guard regions or bloats JIT inner loops with 64-bit overflow traps.
- tradeoff: Embedders must respect 12 distinct `kMaxLength` caps, and `byte_offset + length * sizeof(ElemT)` can STILL overflow or exceed `buffer.ByteLength()` unless validated with checked addition at construction and resize time.
- significance: Sets the exact arithmetic proof target for `PLT-008` (`SandboxLease`) and `CIO-005` (`vuro-napi`): every incoming N-API `TypedArray` must prove `byte_offset % w == 0` and checked `byte_offset + length * w <= buf_len` before exposing a Rust/VURO `&[T]` slice.
- level: V (`include/v8-typed-array.h:27-32,60-62,297-299,349-351`)

### Conditional `V8_ENABLE_CHECKS` Elision on `Cast(Value*)`
- driver: Eliminating redundant runtime type checks in Chromium/Blink hot paths where the caller already verified `value->IsUint8Array()` or holds a statically known slot type.
- alternatives: Unconditional `CheckCast` on every `Cast()` — worse: duplicates type-tag reads on every C++ boundary access after an `Is*Array()` guard.
- tradeoff: Misusing `Cast()` in release builds silently produces type-confused pointers (UB / memory corruption), shifting safety entirely onto embedder discipline.
- significance: Reinforces VURO's boundary rule (`PLT-009`, `CIO-005`): N-API `napi_get_typedarray_info` ALWAYS returns an authoritative runtime `napi_typedarray_type` tag, which `ExternalBufferLease` MUST match unconditionally even in `-O3` release builds (cost is 1 branch per boundary crossing, never inside SIMD loops).
- level: V (`include/v8-typed-array.h:40-45,73-78,203-208`)

### Separate `Float16Array`, `Uint8ClampedArray`, and `BigInt64Array` View Types Over Raw Byte Spans
- driver: ECMAScript mandates distinct element conversion semantics on the same underlying bytes — binary16 rounding (`Float16Array`), saturating round-half-to-even clamping to `[0, 255]` (`Uint8ClampedArray`), and exact 64-bit integer/BigInt conversion without float53 precision loss (`BigInt64Array`/`BigUint64Array`).
- alternatives: Exposing only `Uint8Array` + `DataView` — worse: loses typed SIMD vectorization on JS/Wasm/WebGPU kernels and forces manual endian/clamping logic.
- tradeoff: Expands the FFI surface to 12 view types, including `Float16Array` where C++ lacks a portable scalar `float16_t` (forced to size via `sizeof(uint16_t)`).
- significance: Directly maps onto `PLT-009` (IEEE/int edge semantics) and `CIO-005`/`MIG-004` (`W4`/`W5`/`W7`): VURO's N-API and Wasm/WGSL bridges must support all 12 typed-array tags natively (including `f16` via IEEE binary16 bitcast and `u8_clamped` round-half-to-even) so zero-copy tensors/images/ECS columns pass directly to AVX-512/CUDA/SPIR-V kernels.
- level: V (`include/v8-typed-array.h:88-109,244-261,318-365`)

### Unifying `ArrayBuffer` and `SharedArrayBuffer` Under `ArrayBufferBase` in `New()`
- driver: ECMAScript allows every `TypedArray` subclass to view either thread-local or cross-thread shared memory without doubling the C++ factory API surface (12 vs 24 `New` overloads).
- alternatives: Distinct `SharedUint8Array` / `SharedFloat32Array` types — worse: doubles API/subclass hierarchy and breaks spec polymorphism (`x instanceof Uint8Array` holds for shared views).
- tradeoff: The C++ static type of a `TypedArray` erases whether its backing bytes are shared/concurrently mutable, detachable, resizable, or immutable; callers must dynamically query `GetBuffer()->IsShared()` / `IsImmutable()` / `IsResizableByUserJavaScript()`.
- significance: Critical safety gap for `CIO-005` (`vuro-napi`) and `PLT-008`: creating a Rust `&mut [T]` or issuing non-atomic AVX-512 vector writes over a `TypedArray` backed by a `SharedArrayBuffer` is instant data-race UB! `ExternalBufferLease` MUST dynamically reject non-atomic mutable borrows on `SharedArrayBuffer`-backed views.
- level: V (`include/v8-typed-array.h:64-65,275-276,301-302`)

## VURO Gap & Lean 4 Obligations

- **`GAP-CLOSE-NOW` (`PLT-009`, `CIO-005` — 12-Variant TypedArray ABI & Alignment/Shared Guard)**: Implement exhaustive `TypedArrayKind` dispatch across all 12 V8 types (`u8`, `u8_clamped`, `i8`, `u16`, `i16`, `u32`, `i32`, `f16`, `f32`, `f64`, `i64`, `u64`, `include/v8-typed-array.h:55-365`) with unconditional release-mode tag checks, alignment verification (`byte_offset % w == 0`), overflow-safe bounds checks (`checked_mul` + `checked_add`), and dynamic `SharedArrayBuffer`/`Immutable` gating so non-atomic mutable slices NEVER alias shared or immutable memory.
- **`GAP-CLOSE-NOW` (`PLT-009` — `Float16` & `Uint8Clamped` Numeric Edge Semantics)**: Implement exact IEEE-754 binary16 conversion (`Float16Array`, `:244-261`) and ECMA-262 `ToUint8Clamp` round-half-to-even saturating conversion (`Uint8ClampedArray`, `:88-109`, where `NaN -> 0`, `-0/+0 -> 0`, `<= 0 -> 0`, `>= 255 -> 255`, `x.5` ties to even).
- **`GAP-LEAN4-OBLIGATION` (`PLT-008` — Finite-Width Stride/Alignment/Bounds Proof in `SandboxLease` & `VuroCoreSem`)**: Prove over 64-bit `BitVec`/`UInt64` for all `w ∈ {1, 2, 4, 8}` that `length <= kMaxByteLength / w ∧ byte_offset % w == 0 ∧ byte_offset + length * w <= buf_byte_length` (with `kMaxByteLength <= 2^53 - 1`) implies: (1) zero multiplication/addition wraparound; (2) every element `i < length` has aligned byte address `byte_offset + i * w` strictly within `[0, buf_byte_length - w]`; (3) shrinking a backing RAB to `new_len < byte_offset + length * w` forces `TypedArray::Length() == 0` (`OutOfBounds`). Also formalize `ToUint8Clamp` and `f16`/`f32`/`f64` NaN/overflow edge cases in `VuroCoreSem`.
- **`GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`)**: JS `%TypedArray%.prototype` iteration, `.subarray()` wrapper allocation, species constructors, and `Uint8Array.fromBase64`/`.toHex` remain on host V8/JS.
