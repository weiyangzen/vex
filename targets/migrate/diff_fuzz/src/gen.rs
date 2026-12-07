//! Deterministic `SplitMix64`-seeded TypeScript/JS program generator across 4 families:
//! 1. `ScalarControlFlow`: integer (`Int32Array` exact `i32`) & `f64` control-flow kernels
//!    (`if`/`else`, `while`, `for` loops, helper functions, `Math` helpers).
//! 2. `SoaPipeline`: flat `interface`/`Table<T>` `.filter().map().reduce()` & `.filter().length`.
//! 3. `MultiStepUpdate`: multi-step physics (temporal unrolled), financial, & `Float64Array` kernels.
//! 4. `EdgeCases`: zero-length tables, negative floats, all-filtered-out masks, SIMD tails, large iters.

use std::fmt::Write;

/// Canonical SplitMix64 PRNG (deterministic across all platforms & architectures).
#[derive(Debug, Clone)]
pub struct SplitMix64 { state: u64 }

impl SplitMix64 {
    pub fn new(seed: u64) -> Self { Self { state: seed.wrapping_add(0x9e37_79b9_7f4a_7c15) } }
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    #[inline] pub fn next_u32(&mut self) -> u32 { (self.next_u64() >> 32) as u32 }
    #[inline]
    pub fn range_usize(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo { lo } else { lo + (self.next_u64() % (hi - lo + 1) as u64) as usize }
    }
    #[inline]
    pub fn range_i32(&mut self, lo: i32, hi: i32) -> i32 {
        if hi <= lo { lo } else { (lo as i64 + (self.next_u64() % (hi as i64 - lo as i64 + 1) as u64) as i64) as i32 }
    }
    #[inline] pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T { &items[(self.next_u64() as usize) % items.len()] }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProgramFamily { ScalarControlFlow, SoaPipeline, MultiStepUpdate, EdgeCases }
impl ProgramFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScalarControlFlow => "scalar_control_flow",
            Self::SoaPipeline => "soa_pipeline",
            Self::MultiStepUpdate => "multi_step_update",
            Self::EdgeCases => "edge_cases",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind { IntExact, F64 }
impl OutputKind {
    pub const fn as_str(self) -> &'static str {
        match self { Self::IntExact => "int_exact", Self::F64 => "f64" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoolMaskMode { AllFalse, AllTrue, Pct25, Pct50, Pct75 }

#[derive(Debug, Clone, Copy)]
pub enum ColDataKind { Bool(BoolMaskMode), F64Range { min: f64, span: f64 } }

#[derive(Debug, Clone)]
pub struct ColSpec { pub name: String, pub kind: ColDataKind }

#[derive(Debug, Clone)]
pub enum InputArg {
    Table { struct_name: String, len: usize, cols: Vec<ColSpec>, mutated: bool },
    SliceF64 { len: usize, min: f64, span: f64, mutated: bool },
    SliceI32 { init_vals: Vec<i32>, mutated: bool, result_slot: Option<usize> },
    ScalarF64(f64),
    ScalarI64(i64),
}

#[derive(Debug, Clone)]
pub struct FuzzCase {
    pub seed: u64,
    pub family: ProgramFamily,
    pub variant: String,
    pub module_path: String,
    pub entry_fn: String,
    pub ts_source: String,
    pub args: Vec<InputArg>,
    pub output_kind: OutputKind,
    pub is_compute: bool,
    pub input_seed: u32,
    pub runs: usize,
    pub expect_soa_promotion: bool,
}

fn col_bool(name: &str, mode: BoolMaskMode) -> ColSpec { ColSpec { name: name.into(), kind: ColDataKind::Bool(mode) } }
fn col_f64(name: &str, min: f64, span: f64) -> ColSpec { ColSpec { name: name.into(), kind: ColDataKind::F64Range { min, span } } }

fn fmt_dyadic(v: f64) -> String {
    let mut s = format!("{v}");
    if !s.contains('.') && !s.contains('e') && !s.contains('E') { s.push_str(".0"); }
    s
}

#[allow(clippy::too_many_arguments)]
fn make_case(
    seed: u64, family: ProgramFamily, variant: &str, ts_source: String, args: Vec<InputArg>,
    output_kind: OutputKind, is_compute: bool, input_seed: u32, runs: usize, expect_soa: bool,
) -> FuzzCase {
    FuzzCase {
        seed, family, variant: variant.into(), module_path: format!("fuzz::seed_{seed}"),
        entry_fn: "runKernel".into(), ts_source, args, output_kind, is_compute, input_seed,
        runs, expect_soa_promotion: expect_soa,
    }
}

/// Generates a deterministic suite of `count` cases balanced evenly across all 4 families.
pub fn generate_suite(start_seed: u64, count: usize) -> Vec<FuzzCase> {
    (0..count).map(|i| generate_case(start_seed + i as u64)).collect()
}

/// Generates a single deterministic TS/JS differential fuzz case from `seed`.
pub fn generate_case(seed: u64) -> FuzzCase {
    let mut rng = SplitMix64::new(seed);
    let input_seed = (rng.next_u32() | 1).wrapping_add((seed as u32).wrapping_mul(17));
    match seed % 4 {
        0 => gen_scalar_control_flow(seed, input_seed, &mut rng),
        1 => gen_soa_pipeline(seed, input_seed, &mut rng),
        2 => gen_multi_step_update(seed, input_seed, &mut rng),
        _ => gen_edge_case(seed, input_seed, &mut rng),
    }
}

// ============================================================================
// Family 0: Integer & Float Arithmetic / Control-Flow Kernels
// ============================================================================

fn gen_scalar_control_flow(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    if (seed / 4) % 2 == 0 {
        gen_int_control_flow(seed, input_seed, rng, false)
    } else {
        gen_float_control_flow(seed, input_seed, rng, false)
    }
}

fn gen_int_control_flow(seed: u64, input_seed: u32, rng: &mut SplitMix64, large: bool) -> FuzzCase {
    let (c1, c2, c3) = (rng.range_i32(7, 997), rng.range_i32(13, 1021), rng.range_i32(5, 509));
    let (m1, m2) = (rng.range_i32(3, 29), rng.range_i32(3, 19));
    let (k1, k2, k3) = (rng.range_i32(11, 2047), rng.range_i32(17, 4093), rng.range_i32(3, 251));
    let (k4, k5, k6) = (rng.range_i32(19, 1019), rng.range_i32(23, 2039), rng.range_i32(5, 199));
    let (mask1, mask2) = (*rng.pick(&[1i32, 3, 7]), *rng.pick(&[1i32, 3, 7, 15]));
    let while_limit = if large { rng.range_i32(300_000, 450_000) } else { rng.range_i32(120_000, 220_000) };
    let for_iters = if large { rng.range_usize(300_000, 450_000) } else { rng.range_usize(120_000, 220_000) } as i64;
    let (init0, init1) = (rng.range_i32(101, 65_535), rng.range_i32(31, 4095));

    let ts = format!(
        "export function mixHelper(st: Int32Array): void {{\n\
         \x20   let a = st[0]; let b = st[3];\n\
         \x20   if ((a & {mask1}) === 0) {{ a = ((a + {c1}) ^ (b + {c2})) | 0; }}\n\
         \x20   else {{ a = ((a - {c3}) + ((b & 1023) * {m1})) | 0; }}\n\
         \x20   st[0] = a;\n\
         }}\n\
         export function runKernel(state: Int32Array, iters: number): void {{\n\
         \x20   let acc = state[0]; let step = state[1]; let limit = state[2];\n\
         \x20   while (step < limit) {{\n\
         \x20       if ((acc & {mask2}) === 0) {{ acc = ((acc + {k1}) ^ {k2}) | 0; }}\n\
         \x20       else {{\n\
         \x20           if ((step & 1) === 0) {{ acc = (acc + ((step & 255) * {m2})) | 0; }}\n\
         \x20           else {{ acc = (acc - ((step & 127) + {k3})) | 0; }}\n\
         \x20       }}\n\
         \x20       step += 1;\n\
         \x20   }}\n\
         \x20   state[0] = acc;\n\
         \x20   mixHelper(state);\n\
         \x20   let acc2 = state[0];\n\
         \x20   for (let k = 0; k < iters; k++) {{\n\
         \x20       acc2 = ((acc2 + {k4}) ^ {k5}) | 0;\n\
         \x20       if ((acc2 & 3) === 0) {{ acc2 = (acc2 + {k6}) | 0; }}\n\
         \x20   }}\n\
         \x20   state[0] = acc2;\n\
         }}\n"
    );
    make_case(
        seed,
        if large { ProgramFamily::EdgeCases } else { ProgramFamily::ScalarControlFlow },
        if large { "edge_large_iters_int" } else { "scalar_int_control_flow" },
        ts,
        vec![
            InputArg::SliceI32 { init_vals: vec![init0, 0, while_limit, init1], mutated: true, result_slot: Some(0) },
            InputArg::ScalarI64(for_iters),
        ],
        OutputKind::IntExact, true, input_seed, 5, false,
    )
}

fn gen_float_control_flow(seed: u64, input_seed: u32, rng: &mut SplitMix64, large: bool) -> FuzzCase {
    let (a1, b1) = (*rng.pick(&[0.5, 0.75, 1.25, 1.5]), *rng.pick(&[0.25, 0.375, 0.625]));
    let (a2, b2) = (*rng.pick(&[0.625, 0.875, 1.125]), *rng.pick(&[0.125, 0.25, 0.5]));
    let d1 = *rng.pick(&[0.9375, 0.96875, 0.984375]);
    let d2 = *rng.pick(&[0.875, 0.90625, 0.953125]);
    let d3 = *rng.pick(&[0.953125, 0.9765625, 0.9921875]);
    let (o1, o2, o3) = (*rng.pick(&[0.125, 0.25, 0.5, 0.75]), *rng.pick(&[1.25, 1.75, 2.5]), *rng.pick(&[0.375, 0.625, 1.125]));
    let (th1, th2, cap) = (*rng.pick(&[4.0, 6.0, 8.0, 12.0]), *rng.pick(&[3.5, 5.5, 7.5]), *rng.pick(&[10.0, 14.0, 18.0]));
    let (w1, w2, bonus, c0) = (*rng.pick(&[0.125, 0.25, 0.375]), *rng.pick(&[0.0625, 0.125, 0.25]), *rng.pick(&[0.25, 0.5, 0.75]), *rng.pick(&[0.125, 0.5, 1.0]));
    let wl = if large { rng.range_usize(250_000, 380_000) } else { rng.range_usize(80_000, 160_000) } as f64;
    let steps = if large { rng.range_usize(250_000, 380_000) } else { rng.range_usize(80_000, 160_000) } as i64;
    let (seed_val, gain) = (*rng.pick(&[1.5, 3.25, 5.75, 10.5]), *rng.pick(&[2.25, 4.5, 7.75, 11.25]));

    let ts = format!(
        "export function blendPair(x: number, y: number, bias: number): number {{\n\
         \x20   if (x > y) {{ return x * {} + y * {} + bias; }}\n\
         \x20   else {{ return y * {} + x * {} + bias; }}\n\
         }}\n\
         export function runKernel(seedVal: number, gain: number, steps: number): number {{\n\
         \x20   let acc = seedVal; let cur = gain; let iter = 0.0;\n\
         \x20   while (iter < {}) {{\n\
         \x20       if (cur > {}) {{\n\
         \x20           cur = cur * {} + {};\n\
         \x20           acc += blendPair(cur, {}, {}) * {};\n\
         \x20       }} else {{\n\
         \x20           cur = cur * {} + {};\n\
         \x20           acc += Math.abs(cur) * {} + Math.min(cur, {}) * {};\n\
         \x20       }}\n\
         \x20       iter += 1.0;\n\
         \x20   }}\n\
         \x20   for (let k = 0; k < steps; k++) {{\n\
         \x20       cur = cur * {} + {};\n\
         \x20       acc += cur * {};\n\
         \x20       if (cur > {}) {{ acc += {}; }}\n\
         \x20   }}\n\
         \x20   return acc;\n\
         }}\n",
        fmt_dyadic(a1), fmt_dyadic(b1), fmt_dyadic(a2), fmt_dyadic(b2), fmt_dyadic(wl),
        fmt_dyadic(th1), fmt_dyadic(d1), fmt_dyadic(o1), fmt_dyadic(cap), fmt_dyadic(c0), fmt_dyadic(w1),
        fmt_dyadic(d2), fmt_dyadic(o2), fmt_dyadic(w1), fmt_dyadic(cap), fmt_dyadic(w2),
        fmt_dyadic(d3), fmt_dyadic(o3), fmt_dyadic(w2), fmt_dyadic(th2), fmt_dyadic(bonus),
    );
    make_case(
        seed,
        if large { ProgramFamily::EdgeCases } else { ProgramFamily::ScalarControlFlow },
        if large { "edge_large_iters_f64" } else { "scalar_f64_control_flow" },
        ts,
        vec![InputArg::ScalarF64(seed_val), InputArg::ScalarF64(gain), InputArg::ScalarI64(steps)],
        OutputKind::F64, true, input_seed, 5, false,
    )
}

// ============================================================================
// Family 1: Flat struct / Table<T> .filter().map().reduce() & .count() SoA
// ============================================================================

fn gen_soa_pipeline(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    let field_count = rng.range_usize(2, 6);
    let len = rng.range_usize(80_000, 160_000);
    let mask = *rng.pick(&[BoolMaskMode::Pct25, BoolMaskMode::Pct50, BoolMaskMode::Pct75]);
    let is_count = (seed / 4) % 3 == 2;
    build_soa_pipeline_case(
        seed, input_seed, rng, ProgramFamily::SoaPipeline,
        if is_count { "soa_filter_count" } else { "soa_filter_map_reduce" },
        field_count, len, mask, false, is_count, true,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_soa_pipeline_case(
    seed: u64, input_seed: u32, rng: &mut SplitMix64, family: ProgramFamily, variant: &str,
    num_float_fields: usize, len: usize, mask_mode: BoolMaskMode, negative: bool,
    is_count: bool, is_compute: bool,
) -> FuzzCase {
    let fnames: &[&str] = &["x", "y", "z", "mass", "rate", "bias"];
    let mut cols = vec![col_bool("active", mask_mode)];
    let mut iface = String::from("export interface RowRec {\n    active: boolean;\n");
    let (min_v, span_v) = if negative { (-64.0, 48.0) } else { (0.5, 32.0) };
    for &fname in fnames.iter().take(num_float_fields) {
        cols.push(col_f64(fname, min_v, span_v));
        let _ = writeln!(iface, "    {fname}: number;");
    }
    iface.push_str("}\n");

    let thresh = if negative { *rng.pick(&[-48.0, -40.0, -32.0]) } else { *rng.pick(&[4.0, 8.0, 12.0, 16.0]) };
    let cap = if negative { -18.0 } else { 28.0 };
    let pred_expr = match (rng.next_u64() % 4) as usize {
        0 => "r.active".into(),
        1 => "r.active && r.x > thresh".into(),
        2 if num_float_fields >= 2 => format!("r.active && r.x >= thresh && r.y < {}", fmt_dyadic(cap)),
        _ => "!r.active && r.x > thresh".into(),
    };

    let scale = *rng.pick(&[0.25, 0.5, 1.25, 1.75, 2.5]);
    let init_acc = if negative { *rng.pick(&[-12.5, -4.25, 0.0]) } else { *rng.pick(&[0.0, 5.5, 16.25]) };

    let (ts, args) = if is_count {
        (
            format!("{iface}export function runKernel(rows: RowRec[], thresh: number): number {{\n    return rows.filter(r => {pred_expr}).length;\n}}\n"),
            vec![InputArg::Table { struct_name: "RowRec".into(), len, cols, mutated: false }, InputArg::ScalarF64(thresh)],
        )
    } else {
        let terms: Vec<String> = fnames.iter().take(num_float_fields).enumerate().map(|(idx, &fname)| {
            let w = *rng.pick(&[0.25, 0.5, 0.75, 1.25, 1.5]);
            if idx == 0 && (rng.next_u64() & 1) == 0 && !negative {
                format!("r.{fname} * r.{fname} * {}", fmt_dyadic(w * 0.125))
            } else if negative && idx == 0 {
                format!("(-r.{fname}) * {}", fmt_dyadic(w))
            } else {
                format!("r.{fname} * {}", fmt_dyadic(w))
            }
        }).collect();
        let map_expr = format!("({}) * scale", terms.join(" + "));
        let second = (rng.next_u64() & 1) == 1 && num_float_fields >= 2 && !negative;
        let body = if second {
            format!(
                "    const p1 = rows.filter(r => {pred_expr}).map(r => {map_expr}).reduce((acc, v) => acc + v, {});\n\
                 \x20   const p2 = rows.filter(r => r.active).map(r => r.x * 0.125 + r.y * 0.25).reduce((acc, v) => acc + v, 0.0);\n\
                 \x20   return p1 + p2;\n",
                fmt_dyadic(init_acc)
            )
        } else {
            format!(
                "    return rows.filter(r => {pred_expr}).map(r => {map_expr}).reduce((acc, v) => acc + v, {});\n",
                fmt_dyadic(init_acc)
            )
        };
        (
            format!("{iface}export function runKernel(rows: RowRec[], scale: number, thresh: number): number {{\n{body}}}\n"),
            vec![
                InputArg::Table { struct_name: "RowRec".into(), len, cols, mutated: false },
                InputArg::ScalarF64(scale),
                InputArg::ScalarF64(thresh),
            ],
        )
    };

    make_case(
        seed, family, variant, ts, args,
        if is_count { OutputKind::IntExact } else { OutputKind::F64 },
        is_compute, input_seed, if is_compute { 5 } else { 3 }, true,
    )
}

// ============================================================================
// Family 2: Multi-Step Physics / Financial / TypedArray Update + Sum Kernels
// ============================================================================

fn gen_multi_step_update(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    match (seed / 4) % 3 {
        0 => gen_physics_temporal_kernel(seed, input_seed, rng),
        1 => gen_financial_multistep_kernel(seed, input_seed, rng),
        _ => gen_typed_array_multistep_kernel(seed, input_seed, rng),
    }
}

fn gen_physics_temporal_kernel(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    let (steps, len) = (rng.range_usize(10, 20), rng.range_usize(60_000, 120_000));
    let (dt, drag, grav) = (*rng.pick(&[0.015625, 0.03125]), *rng.pick(&[0.984375, 0.9921875, 0.99609375]), *rng.pick(&[4.0, 6.5, 9.8125]));
    let use_3d = (rng.next_u64() & 1) == 1;
    let mut cols = vec![
        col_bool("active", BoolMaskMode::Pct75), col_f64("mass", 0.5, 8.0),
        col_f64("px", 1.0, 64.0), col_f64("py", 1.0, 64.0),
        col_f64("vx", 0.25, 16.0), col_f64("vy", 0.25, 16.0),
    ];
    let (xf, xu, xk, xp) = if use_3d {
        cols.push(col_f64("pz", 1.0, 64.0));
        cols.push(col_f64("vz", 0.25, 16.0));
        ("    pz: number; vz: number;\n", " b.vz = b.vz * drag; b.pz += b.vz * dt;", " + b.vz * b.vz", " + b.pz")
    } else {
        ("", "", "", "")
    };
    let ts = format!(
        "const STEPS = {steps};\n\
         export interface Body {{ active: boolean; mass: number; px: number; py: number; vx: number; vy: number;\n{xf}}}\n\
         export function runKernel(bodies: Body[], dt: number, drag: number): number {{\n\
         \x20   const gdt = {} * dt;\n\
         \x20   let step = STEPS - STEPS;\n\
         \x20   while (step < STEPS) {{\n\
         \x20       for (let i = 0; i < bodies.length; i++) {{\n\
         \x20           const b = bodies[i];\n\
         \x20           if (b.active) {{\n\
         \x20               b.vx = b.vx * drag; b.vy = (b.vy + gdt) * drag;\n\
         \x20               b.px += b.vx * dt; b.py += b.vy * dt;{xu}\n\
         \x20           }}\n\
         \x20       }}\n\
         \x20       step += 1;\n\
         \x20   }}\n\
         \x20   const ke = bodies.filter(b => b.active).map(b => 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy{xk})).reduce((acc, v) => acc + v, 0.0);\n\
         \x20   const pos = bodies.filter(b => b.active).map(b => b.px + b.py{xp}).reduce((acc, v) => acc + v, 0.0);\n\
         \x20   return ke + 0.001 * pos;\n\
         }}\n",
        fmt_dyadic(grav)
    );
    make_case(
        seed, ProgramFamily::MultiStepUpdate,
        if use_3d { "multistep_physics_3d_temporal" } else { "multistep_physics_2d_temporal" },
        ts,
        vec![InputArg::Table { struct_name: "Body".into(), len, cols, mutated: true }, InputArg::ScalarF64(dt), InputArg::ScalarF64(drag)],
        OutputKind::F64, true, input_seed, 3, true,
    )
}

fn gen_financial_multistep_kernel(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    let (steps, len) = (rng.range_usize(8, 16) as f64, rng.range_usize(60_000, 120_000));
    let (growth, fee, mp) = (*rng.pick(&[1.00390625, 1.0078125, 1.015625]), *rng.pick(&[0.99609375, 0.9921875]), *rng.pick(&[2.0, 5.0, 10.0]));
    let cols = vec![
        col_bool("active", BoolMaskMode::Pct75), col_f64("shares", 1.0, 64.0),
        col_f64("price", 2.0, 128.0), col_f64("coupon", 0.125, 4.0), col_f64("cash", 1.0, 32.0),
    ];
    let ts = format!(
        "export interface Position {{ active: boolean; shares: number; price: number; coupon: number; cash: number; }}\n\
         export function runKernel(positions: Position[], growth: number, fee: number, steps: number): number {{\n\
         \x20   let s = 0.0;\n\
         \x20   while (s < steps) {{\n\
         \x20       for (let i = 0; i < positions.length; i++) {{\n\
         \x20           const p = positions[i];\n\
         \x20           if (p.active) {{ p.price = p.price * growth; p.cash = (p.cash + p.shares * p.coupon * 0.0625) * fee; }}\n\
         \x20       }}\n\
         \x20       s += 1.0;\n\
         \x20   }}\n\
         \x20   return positions.filter(p => p.active && p.price >= {}).map(p => p.shares * p.price + p.cash).reduce((acc, v) => acc + v, 0.0);\n\
         }}\n",
        fmt_dyadic(mp)
    );
    make_case(
        seed, ProgramFamily::MultiStepUpdate, "multistep_financial_portfolio", ts,
        vec![
            InputArg::Table { struct_name: "Position".into(), len, cols, mutated: true },
            InputArg::ScalarF64(growth), InputArg::ScalarF64(fee), InputArg::ScalarF64(steps),
        ],
        OutputKind::F64, true, input_seed, 3, true,
    )
}

fn gen_typed_array_multistep_kernel(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    let (len, steps) = (rng.range_usize(50_000, 100_000), rng.range_usize(6, 12) as f64);
    let (decay, bias) = (*rng.pick(&[0.9375, 0.96875, 0.984375]), *rng.pick(&[0.125, 0.25, 0.5]));
    let ts = format!(
        "export function runKernel(vals: Float64Array, weights: Float64Array, decay: number, bias: number): number {{\n\
         \x20   let s = 0.0;\n\
         \x20   while (s < {}) {{\n\
         \x20       for (let i = 0; i < vals.length; i++) {{ vals[i] = vals[i] * decay + weights[i] * bias; }}\n\
         \x20       s += 1.0;\n\
         \x20   }}\n\
         \x20   let total = 0.0;\n\
         \x20   for (let i = 0; i < vals.length; i++) {{ total += vals[i] * weights[i]; }}\n\
         \x20   return total;\n\
         }}\n",
        fmt_dyadic(steps)
    );
    make_case(
        seed, ProgramFamily::MultiStepUpdate, "multistep_float64array_update", ts,
        vec![
            InputArg::SliceF64 { len, min: 0.5, span: 16.0, mutated: true },
            InputArg::SliceF64 { len, min: 0.25, span: 4.0, mutated: false },
            InputArg::ScalarF64(decay), InputArg::ScalarF64(bias),
        ],
        OutputKind::F64, true, input_seed, 3, false,
    )
}

// ============================================================================
// Family 3: Edge-Case Boundary Inputs
// ============================================================================

fn gen_edge_case(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    match (seed / 4) % 5 {
        0 => gen_edge_zero_len(seed, input_seed, rng),
        1 => gen_edge_negative_floats(seed, input_seed, rng),
        2 => gen_edge_all_filtered(seed, input_seed, rng),
        3 => {
            let tail = *rng.pick(&[1usize, 3, 7, 13, 63, 65]);
            build_soa_pipeline_case(
                seed, input_seed, rng, ProgramFamily::EdgeCases, "edge_unaligned_simd_tail",
                4, tail, BoolMaskMode::AllTrue, false, (seed / 20) % 2 == 1, false,
            )
        }
        _ => if (seed / 20) % 2 == 0 {
            gen_int_control_flow(seed, input_seed, rng, true)
        } else {
            gen_float_control_flow(seed, input_seed, rng, true)
        },
    }
}

fn gen_edge_zero_len(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    match (seed / 20) % 3 {
        0 => build_soa_pipeline_case(seed, input_seed, rng, ProgramFamily::EdgeCases, "edge_zero_len_reduce", 3, 0, BoolMaskMode::Pct50, false, false, false),
        1 => build_soa_pipeline_case(seed, input_seed, rng, ProgramFamily::EdgeCases, "edge_zero_len_count", 3, 0, BoolMaskMode::Pct50, false, true, false),
        _ => {
            let cols = vec![col_bool("active", BoolMaskMode::AllTrue), col_f64("val", 1.0, 8.0), col_f64("vel", 0.5, 4.0)];
            let ts = "export interface EmptyRow { active: boolean; val: number; vel: number; }\n\
                      export function runKernel(rows: EmptyRow[], dt: number): number {\n\
                      \x20   let s = 0.0;\n\
                      \x20   while (s < 6.0) {\n\
                      \x20       for (let i = 0; i < rows.length; i++) { const r = rows[i]; if (r.active) { r.val += r.vel * dt; } }\n\
                      \x20       s += 1.0;\n\
                      \x20   }\n\
                      \x20   return rows.filter(r => r.active).map(r => r.val).reduce((acc, v) => acc + v, 7.25);\n\
                      }\n".into();
            make_case(
                seed, ProgramFamily::EdgeCases, "edge_zero_len_multistep", ts,
                vec![InputArg::Table { struct_name: "EmptyRow".into(), len: 0, cols, mutated: true }, InputArg::ScalarF64(0.125)],
                OutputKind::F64, false, input_seed, 3, true,
            )
        }
    }
}

fn gen_edge_negative_floats(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    if (seed / 20) % 2 == 0 {
        let (len, fields) = (rng.range_usize(128, 1024), rng.range_usize(2, 4));
        build_soa_pipeline_case(seed, input_seed, rng, ProgramFamily::EdgeCases, "edge_negative_floats_soa", fields, len, BoolMaskMode::Pct75, true, false, false)
    } else {
        let (a, b, steps) = (*rng.pick(&[-12.5, -43.25, -99.75]), *rng.pick(&[-3.5, -17.125, -64.5]), rng.range_usize(32, 128) as i64);
        let ts = "export function negClamp(x: number, y: number): number {\n\
                  \x20   const lo = Math.min(x, y); const hi = Math.max(x, y);\n\
                  \x20   return Math.abs(lo) * 0.5 - hi * 0.25;\n\
                  }\n\
                  export function runKernel(a: number, b: number, steps: number): number {\n\
                  \x20   let acc = -1.5; let cur = a;\n\
                  \x20   for (let k = 0; k < steps; k++) { cur = cur * 0.9375 - 0.5; acc -= negClamp(cur, b) * 0.125; }\n\
                  \x20   return acc;\n\
                  }\n".into();
        make_case(
            seed, ProgramFamily::EdgeCases, "edge_negative_floats_scalar", ts,
            vec![InputArg::ScalarF64(a), InputArg::ScalarF64(b), InputArg::ScalarI64(steps)],
            OutputKind::F64, false, input_seed, 3, false,
        )
    }
}

fn gen_edge_all_filtered(seed: u64, input_seed: u32, rng: &mut SplitMix64) -> FuzzCase {
    let len = rng.range_usize(512, 4096);
    match (seed / 20) % 3 {
        0 => {
            let cols = vec![col_bool("active", BoolMaskMode::AllFalse), col_f64("x", 1.0, 16.0), col_f64("y", 1.0, 16.0)];
            let ts = "export interface MaskRow { active: boolean; x: number; y: number; }\n\
                      export function runKernel(rows: MaskRow[], thresh: number): number {\n\
                      \x20   return rows.filter(r => r.active && r.x > thresh).length;\n\
                      }\n".into();
            make_case(
                seed, ProgramFamily::EdgeCases, "edge_all_filtered_count", ts,
                vec![InputArg::Table { struct_name: "MaskRow".into(), len, cols, mutated: false }, InputArg::ScalarF64(0.0)],
                OutputKind::IntExact, false, input_seed, 3, true,
            )
        }
        1 => {
            let cols = vec![col_bool("active", BoolMaskMode::AllFalse), col_f64("x", 1.0, 16.0), col_f64("y", 0.5, 8.0)];
            let ts = "export interface GuardRow { active: boolean; x: number; y: number; }\n\
                      export function runKernel(rows: GuardRow[], delta: number): number {\n\
                      \x20   let s = 0.0;\n\
                      \x20   while (s < 4.0) {\n\
                      \x20       for (let i = 0; i < rows.length; i++) { const r = rows[i]; if (r.active) { r.x = r.x * 2.0 + delta; r.y = r.y + 999.0; } }\n\
                      \x20       s += 1.0;\n\
                      \x20   }\n\
                      \x20   return rows.filter(r => !r.active).map(r => r.x + r.y).reduce((acc, v) => acc + v, 0.0);\n\
                      }\n".into();
            make_case(
                seed, ProgramFamily::EdgeCases, "edge_all_filtered_update_guard", ts,
                vec![InputArg::Table { struct_name: "GuardRow".into(), len, cols, mutated: true }, InputArg::ScalarF64(5.0)],
                OutputKind::F64, false, input_seed, 3, true,
            )
        }
        _ => {
            let cols = vec![col_bool("active", BoolMaskMode::AllTrue), col_f64("x", 0.5, 32.0), col_f64("y", 0.5, 16.0)];
            let ts = "export interface ThreshRow { active: boolean; x: number; y: number; }\n\
                      export function runKernel(rows: ThreshRow[], thresh: number): number {\n\
                      \x20   return rows.filter(r => r.active && r.x > thresh).map(r => r.x * r.y).reduce((acc, v) => acc + v, 42.75);\n\
                      }\n".into();
            make_case(
                seed, ProgramFamily::EdgeCases, "edge_impossible_threshold", ts,
                vec![InputArg::Table { struct_name: "ThreshRow".into(), len, cols, mutated: false }, InputArg::ScalarF64(1000.0)],
                OutputKind::F64, false, input_seed, 3, true,
            )
        }
    }
}
