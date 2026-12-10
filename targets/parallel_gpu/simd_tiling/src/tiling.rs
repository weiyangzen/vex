//! Cache-Aware Tiling & Architecture Micro-Kernel Planner (`GPU-002`, `C-MLIR`).
//!
//! Computes L1d / L2 / L3 cache tile sizes and register micro-tiles for:
//! - [`ArchProfile::Avx512`] (Zen 5 9950X3D2: 48 KiB L1d, 1 MiB L2, 192 MiB L3, 512-bit, 32 ZMM -> 4x16)
//! - [`ArchProfile::Neon`] (ARM64 Apple/Graviton: 128-bit, 32 V -> 4x4)
//! - [`ArchProfile::Sve2`] (ARMv9 SVE2 scalable `vscale`, 32 Z -> 4x[4], honoring `C-MLIR` Rule 6)

use vuro_hir::HirType;
use vuro_runtime_mem::CACHE_LINE_ALIGN;

/// Supported SIMD target microarchitectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArchProfile { Avx512, Neon, Sve2 }

/// Hardware cache hierarchy and SIMD register file parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheSpec {
    pub name: &'static str,
    pub l1d_bytes: usize,
    pub l2_bytes: usize,
    pub l3_bytes: usize,
    pub l3_per_slice_bytes: usize,
    pub vec_bits: usize,
    pub num_vec_regs: usize,
    pub fma_units: usize,
    pub fma_latency: usize,
    pub cache_line_bytes: usize,
    pub is_scalable: bool,
}

impl ArchProfile {
    pub const fn spec(self) -> CacheSpec {
        match self {
            Self::Avx512 => CacheSpec {
                name: "x86_64-znver5-avx512", l1d_bytes: 48 * 1024, l2_bytes: 1024 * 1024,
                l3_bytes: 192 * 1024 * 1024, l3_per_slice_bytes: 96 * 1024 * 1024, vec_bits: 512,
                num_vec_regs: 32, fma_units: 2, fma_latency: 4, cache_line_bytes: CACHE_LINE_ALIGN, is_scalable: false,
            },
            Self::Neon => CacheSpec {
                name: "aarch64-neon", l1d_bytes: 64 * 1024, l2_bytes: 4 * 1024 * 1024,
                l3_bytes: 32 * 1024 * 1024, l3_per_slice_bytes: 32 * 1024 * 1024, vec_bits: 128,
                num_vec_regs: 32, fma_units: 4, fma_latency: 4, cache_line_bytes: CACHE_LINE_ALIGN, is_scalable: false,
            },
            Self::Sve2 => CacheSpec {
                name: "aarch64-sve2-scalable", l1d_bytes: 64 * 1024, l2_bytes: 2 * 1024 * 1024,
                l3_bytes: 64 * 1024 * 1024, l3_per_slice_bytes: 64 * 1024 * 1024, vec_bits: 128,
                num_vec_regs: 32, fma_units: 2, fma_latency: 4, cache_line_bytes: CACHE_LINE_ALIGN, is_scalable: true,
            },
        }
    }

    pub const fn vec_lanes(self, elem: ElemType) -> usize { self.spec().vec_bits / (elem.bytes() * 8) }

    /// Base register micro-tile `(rows_m, cols_n)`: AVX-512 f32 `4x16`, NEON f32 `4x4`, SVE2 f32 `4x[4]`.
    pub const fn base_register_micro_tile(self, elem: ElemType) -> (usize, usize) { (4, self.vec_lanes(elem)) }

    pub const fn mlir_vector_to_llvm_flag(self) -> &'static str {
        match self { Self::Avx512 => "enable-x86vector=true", Self::Neon => "enable-arm-neon=true", Self::Sve2 => "enable-arm-sve=true" }
    }

    pub const fn tag(self) -> &'static str {
        match self { Self::Avx512 => "avx512", Self::Neon => "neon", Self::Sve2 => "sve2" }
    }
}

/// Scalar element types supported by SIMD micro-kernels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElemType { F32, F64, I32, I64 }

impl ElemType {
    pub const fn bytes(self) -> usize { match self { Self::F32 | Self::I32 => 4, Self::F64 | Self::I64 => 8 } }
    pub const fn mlir_name(self) -> &'static str { match self { Self::F32 => "f32", Self::F64 => "f64", Self::I32 => "i32", Self::I64 => "i64" } }
    pub const fn is_float(self) -> bool { matches!(self, Self::F32 | Self::F64) }
    pub const fn zero_literal(self) -> &'static str { if self.is_float() { "0.0" } else { "0" } }
    pub const fn from_hir_type(ty: &HirType) -> Option<Self> {
        match ty {
            HirType::F32 => Some(Self::F32), HirType::F64 => Some(Self::F64),
            HirType::I32 | HirType::U32 => Some(Self::I32),
            HirType::I64 | HirType::U64 | HirType::Handle(_) => Some(Self::I64),
            _ => None,
        }
    }
}

/// Kernel class guiding cache footprint estimation and unrolling strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelKind {
    Saxpy,
    Stencil1D,
    Gemm { m: usize, k: usize, n: usize },
    VectorDotSearch { dim: usize },
    SoaColumnLoop { num_cols: usize, has_reduction: bool },
}

/// Computed cache-aware tiling and register blocking configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileConfig {
    pub arch: ArchProfile,
    pub elem: ElemType,
    pub l1_tile: usize,
    pub l2_tile: usize,
    pub l3_tile: usize,
    pub vec_lanes: usize,
    pub unroll_factor: usize,
    pub reg_tile_m: usize,
    pub reg_tile_n: usize,
    pub scalable: bool,
}

impl TileConfig {
    pub fn mlir_vec_type(&self) -> String { format_mlir_vec_type(&[], self.vec_lanes, self.scalable, self.elem.mlir_name()) }
    pub fn mlir_vec_type_for(&self, elem_mlir: &str) -> String { format_mlir_vec_type(&[], self.vec_lanes, self.scalable, elem_mlir) }
    pub const fn unrolled_step(&self) -> usize { self.vec_lanes * self.unroll_factor }
    pub const fn l1_working_set_bytes(&self, streams: usize) -> usize { self.l1_tile * self.elem.bytes() * streams }

    /// Validates cache-hierarchy, divisibility, and vector-shape invariants (`C-MLIR` Rule 6).
    pub fn validate(&self, streams: usize) -> Result<(), String> {
        let spec = self.arch.spec();
        validate_vector_shape(&[self.reg_tile_m], self.vec_lanes, self.scalable)?;
        if self.unroll_factor == 0 { return Err("unroll_factor must be >= 1".into()); }
        let step = self.unrolled_step();
        if self.l1_tile == 0 || self.l1_tile % step != 0 {
            return Err(format!("l1_tile ({}) not divisible by step ({step})", self.l1_tile));
        }
        if self.l2_tile < self.l1_tile || self.l2_tile % self.l1_tile != 0 {
            return Err(format!("l2_tile ({}) not a multiple of l1_tile ({})", self.l2_tile, self.l1_tile));
        }
        if self.l3_tile < self.l2_tile || self.l3_tile % self.l2_tile != 0 {
            return Err(format!("l3_tile ({}) not a multiple of l2_tile ({})", self.l3_tile, self.l2_tile));
        }
        let ws = self.l1_working_set_bytes(streams.max(1));
        if ws > spec.l1d_bytes { return Err(format!("L1 working set ({ws} B) > L1d ({} B)", spec.l1d_bytes)); }
        Ok(())
    }
}

/// BLIS-style 3-level cache + register blocking plan for GEMM (`M x K x N`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GemmTilePlan {
    pub base: TileConfig,
    pub mr: usize,
    pub nr: usize,
    pub nr_panels: usize,
    pub mc: usize,
    pub kc: usize,
    pub nc: usize,
}

impl GemmTilePlan {
    pub const fn nr_total(&self) -> usize { self.nr * self.nr_panels }
    pub const fn live_vec_regs(&self) -> usize { self.mr * self.nr_panels + self.nr_panels + 2 }
    pub const fn l1_panel_bytes(&self) -> usize { (self.mr + self.nr_total()) * self.kc * self.base.elem.bytes() }
    pub const fn l2_a_block_bytes(&self) -> usize { self.mc * self.kc * self.base.elem.bytes() }
    pub const fn l3_b_block_bytes(&self) -> usize { self.kc * self.nc * self.base.elem.bytes() }

    pub fn validate(&self) -> Result<(), String> {
        let spec = self.base.arch.spec();
        validate_vector_shape(&[self.mr], self.nr, self.base.scalable)?;
        if self.live_vec_regs() > spec.num_vec_regs {
            return Err(format!("GEMM uses {} vec regs > limit {}", self.live_vec_regs(), spec.num_vec_regs));
        }
        if self.mc == 0 || self.mc % self.mr != 0 { return Err(format!("mc {} not multiple of mr {}", self.mc, self.mr)); }
        if self.nc == 0 || self.nc % self.nr_total() != 0 { return Err(format!("nc {} not multiple of {}", self.nc, self.nr_total())); }
        if self.l1_panel_bytes() > spec.l1d_bytes { return Err("L1 panel exceeds L1d".into()); }
        if self.l2_a_block_bytes() > spec.l2_bytes { return Err("L2 A block exceeds L2".into()); }
        if self.l3_b_block_bytes() > spec.l3_per_slice_bytes { return Err("L3 B block exceeds L3 slice".into()); }
        Ok(())
    }
}

/// Computes optimal cache-aware [`TileConfig`] for `(arch, elem, kind)`.
pub fn plan_tiling(arch: ArchProfile, elem: ElemType, kind: KernelKind) -> TileConfig {
    let spec = arch.spec();
    let vec_lanes = arch.vec_lanes(elem);
    let (reg_tile_m, reg_tile_n) = arch.base_register_micro_tile(elem);
    let (streams, unroll_factor) = match kind {
        KernelKind::Saxpy => (2, if spec.is_scalable { 1 } else { 4 }),
        KernelKind::Stencil1D => (3, if spec.is_scalable { 1 } else { 2 }),
        KernelKind::Gemm { .. } => (3, if arch == ArchProfile::Avx512 { 4 } else { 2 }),
        KernelKind::VectorDotSearch { dim } => (2, if spec.is_scalable { 1 } else { (dim / vec_lanes).clamp(1, 4) }),
        KernelKind::SoaColumnLoop { num_cols, has_reduction } => {
            let cols = num_cols.max(1);
            let u = if spec.is_scalable { 1 } else if has_reduction && cols <= 6 { 4 } else if cols <= 8 { 2 } else { 1 };
            (cols, u)
        }
    };
    let step = vec_lanes * unroll_factor;
    let eb = elem.bytes();
    let l1_tile = round_down((spec.l1d_bytes / 2 / (streams * eb)).max(step), step).max(step);
    let l2_tile = round_down((spec.l2_bytes / 2 / (streams * eb)).max(l1_tile), l1_tile).max(l1_tile);
    let l3_tile = round_down((spec.l3_per_slice_bytes / 2 / (streams * eb)).max(l2_tile), l2_tile).max(l2_tile);
    TileConfig { arch, elem, l1_tile, l2_tile, l3_tile, vec_lanes, unroll_factor, reg_tile_m, reg_tile_n, scalable: spec.is_scalable }
}

/// Computes a BLIS-style 3-level cache + register blocking plan for dense `M x K x N` GEMM.
pub fn plan_gemm_tiling(arch: ArchProfile, elem: ElemType, m: usize, k: usize, n: usize, nr_panels: usize) -> GemmTilePlan {
    let spec = arch.spec();
    let base = plan_tiling(arch, elem, KernelKind::Gemm { m, k, n });
    let (mr, nr) = arch.base_register_micro_tile(elem);
    let max_panels = (spec.num_vec_regs.saturating_sub(2) / (mr + 1)).max(1);
    let panels = if spec.is_scalable { 1 } else { nr_panels.clamp(1, max_panels) };
    let nr_total = nr * panels;

    let mut kc = round_down(((spec.l1d_bytes * 3 / 5) / ((mr + nr_total) * elem.bytes())).clamp(32, 256), 16).max(16);
    if k > 0 && k < kc { kc = k.max(1); }
    let mut mc = round_down(((spec.l2_bytes / 2) / (kc * elem.bytes())).clamp(mr, 256), mr).max(mr);
    if m >= mr && m < mc { mc = round_down(m, mr).max(mr); }
    let mut nc = round_down(((spec.l3_per_slice_bytes / 2) / (kc * elem.bytes())).clamp(nr_total, 512), nr_total).max(nr_total);
    if n >= nr_total && n < nc { nc = round_down(n, nr_total).max(nr_total); }
    GemmTilePlan { base, mr, nr, nr_panels: panels, mc, kc, nc }
}

/// Enforces `C-MLIR` Rule 6: static outer register-tile dims, scalable `[N]` only on trailing 1-D dim.
pub fn validate_vector_shape(outer_dims: &[usize], trailing_lanes: usize, scalable: bool) -> Result<(), String> {
    if outer_dims.contains(&0) { return Err("outer vector dims must be static and > 0 (C-MLIR Rule 6)".into()); }
    if trailing_lanes == 0 { return Err("trailing vector lanes must be > 0".into()); }
    if scalable && outer_dims.iter().any(|&d| d > 16) { return Err("scalable outer register tile exceeds budget".into()); }
    Ok(())
}

/// Formats an MLIR `vector<...>` type honoring `C-MLIR` Rule 6 (`[N]` only on trailing dim).
pub fn format_mlir_vec_type(outer_dims: &[usize], trailing_lanes: usize, scalable: bool, elem_mlir: &str) -> String {
    let mut s = String::from("vector<");
    for &d in outer_dims { s.push_str(&d.to_string()); s.push('x'); }
    if scalable { s.push('['); s.push_str(&trailing_lanes.to_string()); s.push(']'); } else { s.push_str(&trailing_lanes.to_string()); }
    s.push('x');
    s.push_str(elem_mlir);
    s.push('>');
    s
}

#[inline]
const fn round_down(val: usize, mult: usize) -> usize { if mult == 0 { val } else { (val / mult) * mult } }
