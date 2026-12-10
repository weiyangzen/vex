//! `VuroHIR` Semantic Mid-End Optimizer (`vuro-hir`).
//!
//! Transforms a type-, MVS-, effect-, and contract-verified `vuro_frontend::TypedProgram`
//! into an optimized, contiguous Turboshaft-inspired `HirProgram` through four composable passes:
//! 1. **Auto-SoA Columnar Layout Decomposition** (`soa`): 64-byte aligned `SoaTableLayout` & `ColLoad`/`ColStore`.
//! 2. **Deforestation Pipeline Loop Fusion & Scalar Opts** (`fusion`): fuses chained/adjacent
//!    `Table<T>` pipelines into a single `FusedColumnLoop` with zero intermediate allocations,
//!    plus constant folding, dominance-scoped `SnapshotTable` load elimination, and DCE.
//! 3. **Perceus FBIP Reuse & Allocation Elision** (`perceus`): reverse-order exact liveness,
//!    size-matched `PerceusDropReuse` -> `PerceusAllocAt`/`PoolAlloc` reuse tokens, unchanged
//!    field skipping, and `ZeroRcElided` / `ArenaZeroRc` marking.
//! 4. **Pure-Effect Parallelism & Heterogeneous Dispatch Planner** (`parallel`): certifies
//!    `SimdVectorize`, `MultiCoreEligible`, and `GpuOffloadEligible` via `Effect::Pure` and
//!    per-row column disjointness (`formal/Specs/EffectSoundness.lean`).

pub mod fusion;
pub mod ir;
pub mod lower;
pub mod parallel;
pub mod perceus;
pub mod printer;
pub mod soa;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use vuro_frontend::TypedProgram;

pub use fusion::{
    can_clone_merge_block, compute_dominators, verify_ssa_dominance, SnapshotTable,
    MAX_CLONE_DOWNSTREAM_PREDS, MAX_CLONE_MERGE_PREDS,
};
pub use ir::{
    AffineColAccess, BlockId, CallOperand, ColAccessKind, ColumnDesc, CountedLoop, DepKind,
    FieldLayout, FusedLoop, FusedReduction, FusionStats, GpuOffloadEligible, HirBinOp, HirBlock,
    HirFnId, HirFunction, HirLocal, HirOp, HirOpNode, HirPipelineStage, HirProgram, HirStats,
    HirType, HirUnaryOp, KernelDepEdge, LocalId, MultiCoreEligible, OpEffects, OpId, ParallelPlan,
    ParallelRejectReason, ParallelStats, ParamAttrs, PerceusStats, PipelineChain, PureDepGraph,
    PureDepNode, RcStrategy, ReductionKind, SimdVectorize, SoaStats, SoaTableLayout, StructLayout,
    SubExprRegion, Terminator, SOA_COL_ALIGN,
};
pub use parallel::DEFAULT_GPU_BLOCK_SIZE;
pub use printer::dump_hir;

/// Configuration for the parallel `VuroHIR` mid-end driver.
#[derive(Debug, Clone)]
pub struct HirConfig {
    pub threads: usize,
}

impl Default for HirConfig {
    fn default() -> Self {
        Self {
            threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        }
    }
}

/// Compiles a checked `vuro_frontend::TypedProgram` into an optimized `HirProgram`
/// using all available CPU threads.
pub fn compile_to_hir(program: &TypedProgram) -> HirProgram {
    compile_to_hir_with_config(program, &HirConfig::default())
}

/// Compiles a checked `vuro_frontend::TypedProgram` into an optimized `HirProgram`
/// with an explicit thread count configuration.
pub fn compile_to_hir_with_config(program: &TypedProgram, config: &HirConfig) -> HirProgram {
    let total_t0 = Instant::now();

    // Stage 0: Parallel AST -> HIR lowering (`std::thread::scope`).
    let lower_t0 = Instant::now();
    let (struct_layouts, mut functions) = lower::lower_program_parallel(program, config.threads);
    let lower_ms = lower_t0.elapsed().as_secs_f64() * 1000.0;

    // Stage 1..4: Build deterministic global SoA table registry, then execute
    // Passes 1..4 lock-free in parallel across all functions.
    let opt_t0 = Instant::now();
    let (soa_tables, struct_to_soa, mut soa_stats) =
        soa::build_soa_table_layouts(&struct_layouts, &functions);

    let num_fns = functions.len();
    let threads = config.threads.max(1).min(num_fns.max(1));

    let fn_slots: Vec<Mutex<Option<HirFunction>>> = functions
        .drain(..)
        .map(|f| Mutex::new(Some(f)))
        .collect();
    let per_fn_stats: Vec<Mutex<Option<(SoaStats, FusionStats, PerceusStats, ParallelStats)>>> =
        (0..num_fns).map(|_| Mutex::new(None)).collect();
    let cursor = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        for _ in 0..threads {
            let (slots_r, stats_r, cur_r, s2s_r, soa_r, structs_r) = (
                &fn_slots,
                &per_fn_stats,
                &cursor,
                &struct_to_soa,
                &soa_tables,
                &struct_layouts,
            );
            scope.spawn(move || loop {
                let idx = cur_r.fetch_add(1, Ordering::Relaxed);
                if idx >= num_fns {
                    break;
                }
                let mut func = slots_r[idx].lock().unwrap().take().unwrap();
                // Pass 1: Auto-SoA row access -> ColLoad/ColStore.
                let s1 = soa::run_soa_pass_on_fn(&mut func, s2s_r);
                // Pass 2: Deforestation pipeline fusion + const fold + load elim + DCE.
                let s2 = fusion::run_fusion_pass_on_fn(&mut func, soa_r);
                // Pass 3: Perceus FBIP reuse & zero-RC elision.
                let s3 = perceus::run_perceus_pass_on_fn(&mut func, structs_r);
                // Pass 4: Pure-effect SIMD / Multi-Core / GPU planner.
                let s4 = parallel::run_parallel_pass_on_fn(&mut func);

                *slots_r[idx].lock().unwrap() = Some(func);
                *stats_r[idx].lock().unwrap() = Some((s1, s2, s3, s4));
            });
        }
    });

    let mut total_ops = 0usize;
    let mut total_blocks = 0usize;
    let mut fusion_stats = FusionStats::default();
    let mut perceus_stats = PerceusStats::default();
    let mut parallel_stats = ParallelStats::default();

    let functions: Vec<HirFunction> = fn_slots
        .into_iter()
        .zip(per_fn_stats)
        .map(|(f_slot, s_slot)| {
            let f = f_slot.into_inner().unwrap().unwrap();
            let (s1, s2, s3, s4) = s_slot.into_inner().unwrap().unwrap();
            soa_stats.merge(s1);
            fusion_stats.merge(s2);
            perceus_stats.merge(s3);
            parallel_stats.merge(s4);
            total_ops += f.ops.len();
            total_blocks += f.blocks.len();
            f
        })
        .collect();

    let pure_dep_graph = parallel::build_pure_dep_graph(&functions);
    let optimize_ms = opt_t0.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_t0.elapsed().as_secs_f64() * 1000.0;

    HirProgram {
        struct_layouts,
        soa_tables,
        functions,
        pure_dep_graph,
        stats: HirStats {
            threads_used: threads,
            functions_compiled: num_fns,
            total_ops,
            total_blocks,
            lower_ms,
            optimize_ms,
            total_ms,
            soa: soa_stats,
            fusion: fusion_stats,
            perceus: perceus_stats,
            parallel: parallel_stats,
        },
    }
}
