//! VURO Zero-Copy C-ABI & WebAssembly Component Model Interop Layer (`vuro-ffi-wasm`).
//! Zero external crates; built on `vuro-runtime-mem`, `vuro-pal`, and `vuro-io-runtime`.

pub mod c_abi_bridge;
pub mod canonical_abi;
pub mod wasm_module;
pub mod wit;

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FfiWasmError {
    CAbi { code: i32, message: &'static str },
    WitParse { line: usize, col: usize, message: String },
    CanonicalAbi(String),
    WasmInvalid(String),
    Toolchain(String),
}

impl fmt::Display for FfiWasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CAbi { code, message } => write!(f, "C-ABI error ({code}): {message}"),
            Self::WitParse { line, col, message } => write!(f, "WIT parse error {line}:{col}: {message}"),
            Self::CanonicalAbi(m) => write!(f, "Canonical ABI error: {m}"),
            Self::WasmInvalid(m) => write!(f, "Wasm validation error: {m}"),
            Self::Toolchain(m) => write!(f, "Toolchain error: {m}"),
        }
    }
}

impl std::error::Error for FfiWasmError {}
pub type FfiWasmResult<T> = Result<T, FfiWasmError>;

pub use c_abi_bridge::{
    VuroErrorC, VuroHandleC, VuroSliceF64, VuroSliceU8, VuroStrC, VuroTableView, VURO_FFI_OK,
    VURO_SLICE_FLAG_ALIGNED_64, VURO_SLICE_FLAG_BORROWED, VURO_SLICE_FLAG_IO_FIXED,
    VURO_SLICE_FLAG_MUTABLE, VURO_SLICE_FLAG_UTF8, VURO_TABLE_VIEW_MAX_COLS,
};
pub use canonical_abi::{
    align_of_type, align_to, flatten_value, lift_from_memory, lower_alloc, lower_to_memory,
    size_of_type, unflatten_value, CanonValue, FlatVal, LinearMemory, TypeRegistry,
};
pub use wasm_module::{
    build_minimal_wasm_module, compile_c_to_wasm32, find_wasm32_toolchain, validate_wasm_binary,
    ValidatedWasmModule, WasmExport, WasmExportKind, WasmFuncType, WasmImport, WasmLimits,
    WasmValType, WASM_MAGIC, WASM_VERSION_1,
};
pub use wit::{
    emit_c_abi_header, emit_vuro_stubs, parse_wit, validate_vuro_syntax, VuroSyntaxSummary,
    WitDocument, WitEnum, WitFunc, WitInterface, WitPackage, WitParam, WitRecord, WitType,
    WitWorld,
};
