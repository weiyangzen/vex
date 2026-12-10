//! VURO Browser & Future-Browser Web Layer (`vuro-web`, MIG-004).
//!
//! Three integrated zero-dependency pillars:
//! 1. `bindgen`: Declarative `WebIDL / WIT -> VURO` instant API generator emitting
//!    typed `.vuro`, browser `.mjs` + `.d.ts`, native VURO browser `*_native_host.h`,
//!    and Lean 4 `*_Contract.lean` proofs in milliseconds.
//! 2. `reactive_soa`: Zero-GC, zero-VDOM, zero-lifetime fine-grained reactive
//!    `Signal<T>` / `Computed<T>` DAG + flat columnar SoA `SceneTree` with
//!    dual-target `--target web` (Wasm32) and `--target native` (C-ABI) parity.
//! 3. `wasm_emit`, `wgsl_emit`, `bundler`: Dead-stripped Wasm32 binary emitter
//!    with custom `name` section, SoA-matched WebGPU `.wgsl` emitter + validator,
//!    and `.mjs`/`.d.ts` bundler with V8 `ExternalBufferLease` + `memory.grow`
//!    epoch detachment guard.

pub mod bindgen;
pub mod bundler;
pub mod reactive_soa;
pub mod wasm_emit;
pub mod wgsl_emit;
