//! `effect(pure)` auto-parallel lowering policy & MLIR `scf.parallel` -> `vuro_par_*` emitter.
//!
//! Enforces VURO's algebraic-effect safety contract (`C-KOKA`, `C-MLIR`): only loops
//! statically proven `effect(pure)` (no I/O, no aliased global mutation, no exceptions)
//! are eligible for work-stealing CPU lowering via `vuro_par_for` / `vuro_par_reduce_f64`.

use std::fmt::Write as _;
use vuro_pal::sync::TopologyInfo;

/// Default inline-vs-parallel crossover threshold (elements).
pub const DEFAULT_ADAPTIVE_THRESHOLD: usize = 4096;

/// Bitset representing static algebraic effects inferred for a loop body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EffectSet(u32);

impl EffectSet {
    pub const PURE: Self = Self(0);
    pub const IO: Self = Self(1 << 0);
    pub const MUT_GLOBAL: Self = Self(1 << 1);
    pub const THROW: Self = Self(1 << 2);
    pub const ALLOC_ESCAPE: Self = Self(1 << 3);

    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline(always)]
    pub const fn is_pure(self) -> bool {
        self.0 == 0
    }

    #[inline(always)]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }
}

/// Loop kernel pattern recognized by the `effect(pure)` auto-parallelizer.
#[derive(Debug, Clone, PartialEq)]
pub enum PureLoopKind {
    /// Element-wise / index-parallel map or gather kernel (`vuro_par_for`).
    ParallelFor { body_symbol: String },
    /// Associative `f64` reduction kernel (`vuro_par_reduce_f64`).
    ParallelReduceF64 {
        map_symbol: String,
        combine_symbol: Option<String>,
        identity: f64,
    },
}

/// High-level loop descriptor handed from HIR/MLIR to the auto-parallel cost model.
#[derive(Debug, Clone)]
pub struct PureLoopSpec {
    pub kernel_name: String,
    pub effects: EffectSet,
    pub elem_bytes: usize,
    pub work_per_elem_ops: usize,
    pub trip_count_hint: Option<usize>,
    pub kind: PureLoopKind,
}

/// Reason a loop stays sequential instead of dispatching to `VuroPool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequentialReason {
    ImpureEffects,
    BelowAdaptiveThreshold,
    SingleHardwareThread,
}

/// Lowering decision computed by [`analyze_pure_loop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoweringPlan {
    InlineScalar {
        reason: SequentialReason,
    },
    WorkStealingCpu {
        runtime_symbol: &'static str,
        adaptive_threshold: usize,
        chunk_size: usize,
        target_threads: usize,
    },
}

/// Computes a cache-line-aligned chunk size targeting ~4 steals-ready tasks per worker.
#[inline]
pub fn recommend_chunk_size(len: usize, num_threads: usize, elem_bytes: usize, cache_line: usize) -> usize {
    let workers = num_threads.max(1);
    let elems_per_line = (cache_line / elem_bytes.max(1)).max(1);
    let target_tasks = workers.saturating_mul(4).max(1);
    let raw = (len + target_tasks - 1) / target_tasks;
    let clamped = raw.clamp(elems_per_line.max(64), 32_768);
    let rem = clamped % elems_per_line;
    if rem == 0 { clamped } else { clamped + (elems_per_line - rem) }
}

/// Analyzes an `effect(pure)` loop spec against host hardware topology.
pub fn analyze_pure_loop(spec: &PureLoopSpec, topo: TopologyInfo) -> LoweringPlan {
    if !spec.effects.is_pure() {
        return LoweringPlan::InlineScalar { reason: SequentialReason::ImpureEffects };
    }
    if topo.logical_cpus <= 1 {
        return LoweringPlan::InlineScalar { reason: SequentialReason::SingleHardwareThread };
    }
    if let Some(n) = spec.trip_count_hint {
        if n < DEFAULT_ADAPTIVE_THRESHOLD {
            return LoweringPlan::InlineScalar { reason: SequentialReason::BelowAdaptiveThreshold };
        }
    }
    let est_len = spec.trip_count_hint.unwrap_or(1_048_576);
    let chunk_size = recommend_chunk_size(
        est_len,
        topo.logical_cpus,
        spec.elem_bytes,
        topo.cache_line_bytes,
    );
    let runtime_symbol = match spec.kind {
        PureLoopKind::ParallelFor { .. } => "vuro_par_for",
        PureLoopKind::ParallelReduceF64 { .. } => "vuro_par_reduce_f64",
    };
    LoweringPlan::WorkStealingCpu {
        runtime_symbol,
        adaptive_threshold: DEFAULT_ADAPTIVE_THRESHOLD,
        chunk_size,
        target_threads: topo.logical_cpus,
    }
}

/// Emits MLIR textual IR lowering an `effect(pure)` loop through `scf.parallel`
/// into an adaptive runtime dispatch call targeting `libvuro_multicore.a`.
pub fn emit_mlir_lowering(spec: &PureLoopSpec, plan: &LoweringPlan) -> String {
    let mut out = String::with_capacity(768);
    let _ = writeln!(out, "// VURO effect(pure) auto-parallel lowering for @{}", spec.kernel_name);
    match plan {
        LoweringPlan::InlineScalar { reason } => {
            let _ = writeln!(out, "// Kept inline scalar: {:?}", reason);
            let _ = writeln!(out, "func.func @{}(%len: index, %ctx: !llvm.ptr) {{", spec.kernel_name);
            let _ = writeln!(out, "  %c0 = arith.constant 0 : index");
            let _ = writeln!(out, "  %c1 = arith.constant 1 : index");
            let _ = writeln!(out, "  scf.for %i = %c0 to %len step %c1 {{");
            let _ = writeln!(out, "    // inline body");
            let _ = writeln!(out, "  }}");
            let _ = writeln!(out, "  return");
            let _ = writeln!(out, "}}");
        }
        LoweringPlan::WorkStealingCpu {
            runtime_symbol,
            adaptive_threshold,
            chunk_size,
            target_threads,
        } => {
            let _ = writeln!(
                out,
                "// Lowered via scf.parallel -> @{} (threads={}, chunk={}, threshold={})",
                runtime_symbol, target_threads, chunk_size, adaptive_threshold
            );
            match &spec.kind {
                PureLoopKind::ParallelFor { body_symbol } => {
                    let _ = writeln!(
                        out,
                        "func.func private @vuro_par_for(index, index, !llvm.ptr, !llvm.ptr)"
                    );
                    let _ = writeln!(out, "func.func @{}(%len: index, %ctx: !llvm.ptr) {{", spec.kernel_name);
                    let _ = writeln!(out, "  %c_chunk = arith.constant {} : index", chunk_size);
                    let _ = writeln!(out, "  %c_thresh = arith.constant {} : index", adaptive_threshold);
                    let _ = writeln!(out, "  %is_small = arith.cmpi slt, %len, %c_thresh : index");
                    let _ = writeln!(out, "  scf.if %is_small {{");
                    let _ = writeln!(out, "    %c0 = arith.constant 0 : index");
                    let _ = writeln!(out, "    func.call @{}(%c0, %len, %c0, %ctx) : (index, index, index, !llvm.ptr) -> ()", body_symbol);
                    let _ = writeln!(out, "  }} else {{");
                    let _ = writeln!(out, "    %fn = llvm.mlir.addressof @{} : !llvm.ptr", body_symbol);
                    let _ = writeln!(out, "    func.call @vuro_par_for(%len, %c_chunk, %fn, %ctx) : (index, index, !llvm.ptr, !llvm.ptr) -> ()");
                    let _ = writeln!(out, "  }}");
                    let _ = writeln!(out, "  return");
                    let _ = writeln!(out, "}}");
                }
                PureLoopKind::ParallelReduceF64 {
                    map_symbol,
                    combine_symbol,
                    identity,
                } => {
                    let _ = writeln!(
                        out,
                        "func.func private @vuro_par_reduce_f64(index, index, f64, !llvm.ptr, !llvm.ptr, !llvm.ptr) -> f64"
                    );
                    let _ = writeln!(
                        out,
                        "func.func @{}(%len: index, %ctx: !llvm.ptr) -> f64 {{",
                        spec.kernel_name
                    );
                    let _ = writeln!(out, "  %c_chunk = arith.constant {} : index", chunk_size);
                    let _ = writeln!(out, "  %id = arith.constant {:.17e} : f64", identity);
                    let _ = writeln!(out, "  %map_fn = llvm.mlir.addressof @{} : !llvm.ptr", map_symbol);
                    if let Some(comb) = combine_symbol {
                        let _ = writeln!(out, "  %comb_fn = llvm.mlir.addressof @{} : !llvm.ptr", comb);
                    } else {
                        let _ = writeln!(out, "  %comb_fn = llvm.mlir.zero : !llvm.ptr");
                    }
                    let _ = writeln!(
                        out,
                        "  %res = func.call @vuro_par_reduce_f64(%len, %c_chunk, %id, %map_fn, %comb_fn, %ctx) : (index, index, f64, !llvm.ptr, !llvm.ptr, !llvm.ptr) -> f64"
                    );
                    let _ = writeln!(out, "  return %res : f64");
                    let _ = writeln!(out, "}}");
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_topo(cpus: usize) -> TopologyInfo {
        TopologyInfo { logical_cpus: cpus, cache_line_bytes: 64, page_bytes: 4096 }
    }

    #[test]
    fn impure_loops_never_auto_parallelize() {
        let spec = PureLoopSpec {
            kernel_name: "io_log".into(),
            effects: EffectSet::IO,
            elem_bytes: 8,
            work_per_elem_ops: 16,
            trip_count_hint: Some(1_048_576),
            kind: PureLoopKind::ParallelFor { body_symbol: "body_io".into() },
        };
        assert_eq!(
            analyze_pure_loop(&spec, fake_topo(32)),
            LoweringPlan::InlineScalar { reason: SequentialReason::ImpureEffects }
        );
    }

    #[test]
    fn small_pure_loops_stay_inline_large_lower_to_vuro_par() {
        let small = PureLoopSpec {
            kernel_name: "tiny_map".into(),
            effects: EffectSet::PURE,
            elem_bytes: 8,
            work_per_elem_ops: 8,
            trip_count_hint: Some(1024),
            kind: PureLoopKind::ParallelFor { body_symbol: "body_tiny".into() },
        };
        assert_eq!(
            analyze_pure_loop(&small, fake_topo(32)),
            LoweringPlan::InlineScalar { reason: SequentialReason::BelowAdaptiveThreshold }
        );

        let big = PureLoopSpec {
            kernel_name: "pagerank_step".into(),
            effects: EffectSet::PURE,
            elem_bytes: 8,
            work_per_elem_ops: 24,
            trip_count_hint: Some(1_048_576),
            kind: PureLoopKind::ParallelFor { body_symbol: "pagerank_chunk".into() },
        };
        let plan = analyze_pure_loop(&big, fake_topo(32));
        match &plan {
            LoweringPlan::WorkStealingCpu { runtime_symbol, chunk_size, target_threads, .. } => {
                assert_eq!(*runtime_symbol, "vuro_par_for");
                assert_eq!(*target_threads, 32);
                assert!(*chunk_size >= 64 && *chunk_size % 8 == 0);
            }
            other => panic!("expected WorkStealingCpu, got {other:?}"),
        }
        let mlir = emit_mlir_lowering(&big, &plan);
        assert!(mlir.contains("@vuro_par_for") && mlir.contains("arith.cmpi slt"));
    }

    #[test]
    fn pure_reduction_lowers_to_vuro_par_reduce_f64() {
        let spec = PureLoopSpec {
            kernel_name: "sum_weights".into(),
            effects: EffectSet::PURE,
            elem_bytes: 8,
            work_per_elem_ops: 4,
            trip_count_hint: Some(1_048_576),
            kind: PureLoopKind::ParallelReduceF64 {
                map_symbol: "sum_chunk".into(),
                combine_symbol: None,
                identity: 0.0,
            },
        };
        let plan = analyze_pure_loop(&spec, fake_topo(32));
        let mlir = emit_mlir_lowering(&spec, &plan);
        assert!(mlir.contains("@vuro_par_reduce_f64") && mlir.contains("@sum_chunk"));
    }
}
