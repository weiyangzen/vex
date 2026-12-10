//! `vuro-diff-fuzz`: Automated V8 (Node.js) vs VURO MLIR-20 Differential Fuzzer.
//!
//! Deterministically generates strict TypeScript/JS programs across 4 families using
//! `SplitMix64`, migrates them via `vuro-ts-migrate`, validates frontend/HIR/MLIR lowering,
//! compiles native ELF binaries via `vuro-mlir-backend` (`mlir-opt-20` + `clang-20`), executes
//! both Node.js V8 and compiled VURO binaries on bit-identical inputs, asserts strict semantic
//! parity (`0` diff for integers, `<= 1e-10` relative error for `f64`), and records structured
//! JSON speedup receipts.

pub mod gen;
pub mod runner;

pub use gen::{
    generate_case, generate_suite, ColDataKind, ColSpec, FuzzCase, InputArg, OutputKind,
    ProgramFamily, SplitMix64,
};
pub use runner::{
    check_f64_parity, check_int_parity, discover_node, run_case_structural, run_suite,
    CaseOutcome, DiffValue, FuzzReceipt, RunnerConfig, RunnerMode, SpeedupStats,
    DEFAULT_F64_REL_TOL,
};
