// SPDX-License-Identifier: Apache-2.0
//! Single-source batch W3C/WHATWG `WebIDL 2nd Edition -> VuroWebABI v1` compiler,
//! deterministic `.vuro` / ISO C11 / canonical JSON manifest emitters, and runtime
//! host dispatch capability & `[SecureContext]` validator.

#![forbid(unsafe_code)]

pub mod corpus;
pub mod dispatch;
pub mod emit;
pub mod ir;
pub mod webidl;

pub use corpus::{STANDARD_CORPUS, STANDARD_DOMAIN_COUNT};
pub use dispatch::{CallerContext, DispatchEntry, DispatchError, DispatchTable};
pub use emit::{emit_all, emit_c11_header, emit_manifest_json, emit_vuro_module, EmittedBundle};
pub use ir::{
    compile_specs, effect_mask_from_name, effect_names, verify_opcode_table, DomainIr, DomainSpec,
    InterfaceIr, InterfaceKind, MemberOpKind, OpcodeEntry, ResolvedType, WebAbiIr, ALL_EFFECTS,
    EFFECT_AUDIO, EFFECT_CLIPBOARD, EFFECT_CRYPTO, EFFECT_DOM, EFFECT_GPU, EFFECT_NET,
    EFFECT_STORAGE, SCHEMA_TAG, SCHEMA_VERSION,
};
pub use webidl::{parse_document, Diagnostic, Document, IdlType, PrimType, Span};

/// Compile the bundled 9-domain standard W3C/WHATWG WebIDL corpus into `WebAbiIr`.
pub fn compile_standard_corpus() -> Result<WebAbiIr, Vec<Diagnostic>> {
    compile_specs(&STANDARD_CORPUS)
}
