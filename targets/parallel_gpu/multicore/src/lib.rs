//! VURO M:N Lock-Free Work-Stealing Multi-Core Scheduler & `effect(pure)` Auto-Parallel Runtime.
//!
//! - [`deque`]: 64-byte cache-line-padded Chase-Lev lock-free work-stealing deque.
//! - [`pool`]: Persistent M:N thread pool (`VuroPool`) with Linux core pinning, futex parking,
//!   zero-allocation static dispatch, `parallel_for`, `parallel_reduce_f64`, and adaptive threshold.
//! - [`pure_lower`]: `effect(pure)` purity analysis, cache-aware chunk cost model, and MLIR
//!   `scf.parallel` -> `vuro_par_*` lowering IR emitter.
//! - [`c_abi`]: `extern "C"` exports (`vuro_par_init`, `vuro_par_for`, `vuro_par_reduce_f64`,
//!   `vuro_par_threads`) declared in `include/vuro_par.h`.

pub mod c_abi;
pub mod deque;
pub mod pool;
pub mod pure_lower;

pub use deque::{new_deque, CachePadded, DequeItem, RangeTask, Steal, Stealer, WorkerDeque};
pub use pool::{primary_l3_domain_info, PoolConfig, VuroPool};
pub use pure_lower::{
    analyze_pure_loop, emit_mlir_lowering, recommend_chunk_size, EffectSet, LoweringPlan,
    PureLoopKind, PureLoopSpec, SequentialReason, DEFAULT_ADAPTIVE_THRESHOLD,
};
