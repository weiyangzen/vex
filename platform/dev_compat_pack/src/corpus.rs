//! 50-snippet benchmark corpus of realistic broken LLM-generated `.vuro` programs (`>= 98%` 1-pass heal SLA).

use std::time::Instant;

use vuro_lsp_lite::json::JsonValue;
use vuro_v12::compile_source;

use crate::json_fix::{apply_fix_suggestions, check_and_fix};

#[derive(Debug, Clone, Copy)]
pub struct BrokenSnippetCase { pub id: &'static str, pub category: &'static str, pub broken_vx: &'static str }

const fn c(id: &'static str, category: &'static str, broken_vx: &'static str) -> BrokenSnippetCase {
    BrokenSnippetCase { id, category, broken_vx }
}

#[derive(Debug, Clone)]
pub struct CaseOutcome {
    pub id: &'static str, pub category: &'static str, pub initially_broken: bool,
    pub healed_ok: bool, pub single_pass_patch_exact: bool, pub fix_count: usize,
    pub rounds: usize, pub failure_detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CorpusBenchmarkReport {
    pub total_cases: usize, pub initially_broken_cases: usize, pub healed_cases: usize,
    pub single_pass_exact_cases: usize, pub heal_rate_pct: f64, pub elapsed_ms: f64,
    pub outcomes: Vec<CaseOutcome>,
}

impl CorpusBenchmarkReport {
    pub fn meets_sla(&self) -> bool {
        self.total_cases >= 50 && self.initially_broken_cases == self.total_cases
            && self.healed_cases * 100 >= self.total_cases * 98 && self.single_pass_exact_cases == self.healed_cases
    }

    pub fn to_json(&self) -> String {
        let failed: Vec<JsonValue> = self.outcomes.iter()
            .filter(|o| !o.healed_ok || !o.single_pass_patch_exact || !o.initially_broken)
            .map(|o| JsonValue::obj(vec![
                ("id", JsonValue::Str(o.id.into())), ("category", JsonValue::Str(o.category.into())),
                ("detail", JsonValue::Str(o.failure_detail.clone().unwrap_or_default())),
            ])).collect();
        JsonValue::obj(vec![
            ("schema_version", JsonValue::Str("vuro-vibe-corpus-bench/v1".into())),
            ("total_cases", JsonValue::Int(self.total_cases as i64)),
            ("initially_broken_cases", JsonValue::Int(self.initially_broken_cases as i64)),
            ("healed_cases", JsonValue::Int(self.healed_cases as i64)),
            ("single_pass_exact_cases", JsonValue::Int(self.single_pass_exact_cases as i64)),
            ("heal_rate_pct", JsonValue::Float(self.heal_rate_pct)),
            ("sla_target_pct", JsonValue::Float(98.0)),
            ("sla_passed", JsonValue::Bool(self.meets_sla())),
            ("elapsed_ms", JsonValue::Float(self.elapsed_ms)),
            ("failures", JsonValue::Array(failed)),
        ]).to_json()
    }
}

pub const LLM_BROKEN_CORPUS_50: [BrokenSnippetCase; 50] = [
    c("case_01_missing_module_header", "module_header", "fn add(a: i64, b: i64) -> i64 effect(pure) { return a + b; }"),
    c("case_02_missing_module_semicolon", "module_header", "module llm::math\nfn sub(a: i64, b: i64) -> i64 effect(pure) { return a - b; }"),
    c("case_03_rust_pub_fn_and_struct", "syntax_compat", "module llm::pub_mod;\npub struct Vec2 { x: f64, y: f64 }\npub fn norm2(v: Vec2) -> f64 effect(pure) { return v.x * v.x + v.y * v.y; }"),
    c("case_04_rust_unit_return_type", "syntax_compat", "module llm::unit_ret;\nfn noop(x: i64) -> () effect(pure) { let _y: i64 = x; }"),
    c("case_05_foreign_usize_isize_types", "syntax_compat", "module llm::foreign_ty;\nfn idx_delta(i: usize, off: isize) -> i64 effect(pure) { return to_i64(i) + off; }"),
    c("case_06_ts_string_boolean_number_types", "syntax_compat", "module llm::ts_ty;\nfn choose(flag: boolean, a: number, _tag: string) -> f64 effect(pure) { if flag { return a; } return 0.0f64; }"),
    c("case_07_missing_effect_clause", "syntax_compat", "module llm::no_eff;\nfn mul(a: i64, b: i64) -> i64 { return a * b; }"),
    c("case_08_missing_ret_and_effect", "syntax_compat", "module llm::bare_fn;\nfn touch(a: i32) { let _b: i32 = a; }"),
    c("case_09_int_zero_in_f64_let", "numeric_suffix", "module llm::num1;\nfn zero_f64() -> f64 effect(pure) { let acc: f64 = 0; return acc; }"),
    c("case_10_int_lit_in_f64_return", "numeric_suffix", "module llm::num2;\nfn one_f64(flag: bool) -> f64 effect(pure) { if flag { return 1; } return -1; }"),
    c("case_11_int_lit_in_f32_comparison", "numeric_suffix", "module llm::num3;\nfn is_pos(v: f32) -> bool effect(pure) { return v > 0; }"),
    c("case_12_int_lit_in_struct_f64_fields", "numeric_suffix", "module llm::num4;\nstruct Pt { x: f64, y: f64 }\nfn origin() -> Pt effect(pure) { return Pt { x: 0, y: 0 }; }"),
    c("case_13_rust_usize_isize_literal_suffixes", "numeric_suffix", "module llm::num5;\nfn sum_idx() -> i64 effect(pure) { let a: u64 = 16usize; let b: i64 = 4isize; return to_i64(a) + b; }"),
    c("case_14_c_float_f_and_ull_suffixes", "numeric_suffix", "module llm::num6;\nfn c_lits() -> f64 effect(pure) { let a: f32 = 2.5f; let b: u64 = 100ULL; return to_f64(a) + to_f64(b); }"),
    c("case_15_float_zero_in_i64_slot", "numeric_suffix", "module llm::num7;\nfn bad_zero() -> i64 effect(pure) { let n: i64 = 0.0; return n; }"),
    c("case_16_mixed_untyped_int_and_float_add", "numeric_suffix", "module llm::num8;\nfn mix() -> f64 effect(pure) { return 1 + 2.5; }"),
    c("case_17_widen_u8_to_u16_return", "scalar_width", "module llm::w1;\nfn widen(x: u8) -> u16 effect(pure) { return x; }"),
    c("case_18_widen_i32_to_i64_let", "scalar_width", "module llm::w2;\nfn promote(x: i32) -> i64 effect(pure) { let y: i64 = x; return y; }"),
    c("case_19_widen_f32_to_f64_assign", "scalar_width", "module llm::w3;\nfn fprom(x: f32) -> f64 effect(pure) { let mut y: f64 = 1.0f64; y = x; return y; }"),
    c("case_20_f16_to_f32_return", "scalar_width", "module llm::w4;\nfn half_to_single(h: f16) -> f32 effect(pure) { return h; }"),
    c("case_21_f64_to_u8_clamped", "scalar_width", "module llm::w5;\nfn clamp_px(v: f64) -> u8_clamped effect(pure) { return v; }"),
    c("case_22_binary_i32_plus_i64", "scalar_width", "module llm::w6;\nfn add_mixed(a: i32, b: i64) -> i64 effect(pure) { return a + b; }"),
    c("case_23_compare_u32_lt_u64", "scalar_width", "module llm::w7;\nfn within(idx: u32, cap: u64) -> bool effect(pure) { return idx < cap; }"),
    c("case_24_call_arg_i32_to_u64", "scalar_width", "module llm::w8;\nfn alloc_bytes(n: u64) -> u64 effect(pure) { return n; }\nfn caller(k: i32) -> u64 effect(pure) { return alloc_bytes(k); }"),
    c("case_25_for_range_mixed_i32_i64", "scalar_width", "module llm::w9;\nfn sum_to(n: i64) -> i64 effect(pure) { let mut s: i64 = 0i64; for i in 0i32..n { s += i; } return s; }"),
    c("case_26_pure_calling_io_extern", "effect_lattice", "module llm::eff1;\nextern host fn vuro_print_i64(v: i64) -> void effect(io);\nfn report(v: i64) -> i64 effect(pure) { vuro_print_i64(v); return v; }"),
    c("case_27_pure_calling_async_extern", "effect_lattice", "module llm::eff2;\nextern host fn fetch_tick(id: u64) -> i64 effect(async);\nfn poll_one(id: u64) -> i64 effect(pure) { return fetch_tick(id); }"),
    c("case_28_io_calling_async_fn", "effect_lattice", "module llm::eff3;\nextern host fn net_recv() -> i64 effect(async);\nfn handler() -> i64 effect(io) { return net_recv(); }"),
    c("case_29_transitive_3hop_effect_upgrade", "effect_lattice", "module llm::eff4;\nextern host fn emit_metric(x: f64) -> void effect(io);\nfn leaf(x: f64) -> void effect(pure) { emit_metric(x); }\nfn mid(x: f64) -> f64 effect(pure) { leaf(x); return x; }\nfn top(x: f64) -> f64 effect(pure) { return mid(x); }"),
    c("case_30_pure_mutating_global_signal", "effect_lattice", "module llm::eff5;\nsignal counter: i64 = 0i64;\nfn bump() -> void effect(pure) { counter = counter + 1i64; }"),
    c("case_31_pure_calling_signal_set", "effect_lattice", "module llm::eff6;\nsignal gain: f64 = 1.0f64;\nfn set_gain(g: f64) -> void effect(pure) { gain.set(g); }"),
    c("case_32_rust_async_fn_syntax", "effect_lattice", "module llm::eff7;\nextern host fn await_frame() -> u64 effect(async);\nasync fn next_seq() -> u64 { return await_frame(); }"),
    c("case_33_shader_io_and_non_pow2_workgroup", "effect_lattice", "module llm::eff8;\n@shader(workgroup = 96)\nfn kern(x: f32) -> f32 effect(io) { return x * 2.0f32; }"),
    c("case_34_missing_mut_on_let_reassign", "mut_and_inout", "module llm::mut1;\nfn accum(n: i64) -> i64 effect(pure) { let total: i64 = 0i64; for i in 0i64..n { total = total + i; } return total; }"),
    c("case_35_missing_mut_on_add_assign", "mut_and_inout", "module llm::mut2;\nfn scale_steps(x: f64) -> f64 effect(pure) { let cur: f64 = x; cur += 2.5f64; cur *= 2.0f64; return cur; }"),
    c("case_36_missing_mut_on_struct_field_write", "mut_and_inout", "module llm::mut3;\nstruct Pair { a: i64, b: i64 }\nfn shift(v: i64) -> i64 effect(pure) { let p: Pair = Pair { a: v, b: 1i64 }; p.a += p.b; return p.a; }"),
    c("case_37_missing_inout_at_call_site", "mut_and_inout", "module llm::io1;\nfn inc(v: inout i64) -> void effect(pure) { v += 1i64; }\nfn run() -> i64 effect(pure) { let mut x: i64 = 10i64; inc(x); return x; }"),
    c("case_38_missing_mut_and_inout_together", "mut_and_inout", "module llm::io2;\nfn clear(v: inout f64) -> void effect(pure) { v = 0.0f64; }\nfn run() -> f64 effect(pure) { let x: f64 = 9.5f64; clear(x); return x; }"),
    c("case_39_dual_inout_call_missing_keywords", "mut_and_inout", "module llm::io3;\nfn swap_vals(a: inout i64, b: inout i64) -> void effect(pure) { let t: i64 = a; a = b; b = t; }\nfn main_swap() -> i64 effect(pure) { let x: i64 = 3i64; let y: i64 = 7i64; swap_vals(x, y); return x - y; }"),
    c("case_40_mutated_param_missing_inout_sig_and_call", "mut_and_inout", "module llm::io4;\nstruct Counter { n: i64 }\nfn step_counter(c: Counter) -> void effect(pure) { c.n += 1i64; }\nfn use_counter() -> i64 effect(pure) { let c: Counter = Counter { n: 5i64 }; step_counter(c); return c.n; }"),
    c("case_41_let_missing_type_annotation_literals", "type_inference", "module llm::let1;\nfn demo() -> f64 effect(pure) { let a = 12i64; let b = 3.5f64; let ok_flag = true; if ok_flag { return to_f64(a) + b; } return 0.0f64; }"),
    c("case_42_let_missing_type_annotation_untyped_nums", "type_inference", "module llm::let2;\nfn demo2() -> i64 effect(pure) { let x = 0; let y = 42; return x + y; }"),
    c("case_43_rust_implicit_tail_return_expr", "syntax_compat", "module llm::tail1;\nfn hyp2(a: f64, b: f64) -> f64 effect(pure) { a * a + b * b }"),
    c("case_44_non_bool_if_condition", "bool_cond", "module llm::cond1;\nfn nonzero_sign(n: i64) -> i64 effect(pure) { if n { return 1i64; } return 0i64; }"),
    c("case_45_shared_slice_non_atomic_read_write", "v12_memory", "module llm::mem1;\nfn bump_shared(s: inout SharedSlice<u32>) -> u32 effect(pure) { let v: u32 = s[0]; s[1] = v + 1u32; return v; }"),
    c("case_46_lexical_lease_premature_detach", "v12_memory", "module llm::mem2;\nfn drain(buf: inout Buffer<u8>) -> u64 effect(pure) { let mut n: u64 = 0u64; lease(buf) |view| { n = view.len(); buf.detach(); } return n; }"),
    c("case_47_uncatchable_terminate_match_arm", "v12_result", "module llm::res1;\nfn unwrap_or_zero(r: Result<i64, i32>) -> i64 effect(pure) { match r { ok(v) -> { return v; }, err(_e) -> { return 0i64; }, !Terminate -> { return -1i64; }, } }"),
    c("case_48_compound_vibe_physics_step", "compound_vibe", "struct Particle { x: f64, vx: f64 }\nfn advance(p: inout Particle, dt: f32) { p.x += p.vx * dt; }\nfn sim() -> f64 { let p = Particle { x: 0, vx: 2 }; advance(p, 0.5f); return p.x; }"),
    c("case_49_compound_vibe_telemetry_io", "compound_vibe", "extern host fn vuro_print_f64(v: f64) -> void effect(io);\nsignal threshold: f64 = 10.0f64;\npub fn record(sample: i32) -> bool effect(pure) { let scaled = to_f64(sample) * 1.5; if sample { threshold.set(scaled); vuro_print_f64(scaled); } return scaled > 0; }"),
    c("case_50_compound_vibe_soa_table_pipeline", "compound_vibe", "extern host fn vuro_table_new_Row(cap: u64) -> Table<Row> effect(io);\nstruct Row { weight: f64, active: bool }\nfn build_and_sum(n: i32) -> f64 effect(pure) { let rows: Table<Row> = vuro_table_new_Row(n); let i = 0; while i < n { rows.push(Row { weight: 2, active: true }); i += 1; } return rows.where(r -> r.active).map(r -> r.weight).sum(w -> w); }"),
];

pub fn run_50_case_benchmark() -> CorpusBenchmarkReport {
    let t0 = Instant::now();
    let (mut initially_broken_cases, mut healed_cases, mut single_pass_exact_cases) = (0usize, 0usize, 0usize);
    let mut outcomes = Vec::with_capacity(LLM_BROKEN_CORPUS_50.len());

    for case in &LLM_BROKEN_CORPUS_50 {
        let filename = format!("{}.vuro", case.id);
        let initially_broken = !compile_source(&filename, case.broken_vx).is_ok();
        if initially_broken { initially_broken_cases += 1; }

        let report = check_and_fix(&filename, case.broken_vx);
        let patched_once = apply_fix_suggestions(case.broken_vx, &report.fixes);
        let single_pass_exact = patched_once.as_ref().map_or(false, |s| s == &report.healed_source && compile_source(&filename, s).is_ok());

        if report.healed_valid { healed_cases += 1; }
        if report.healed_valid && single_pass_exact { single_pass_exact_cases += 1; }

        let failure_detail = if !initially_broken { Some("snippet compiled without errors before repair".into()) }
            else if !report.healed_valid { Some(report.final_diagnostics_json) }
            else if !single_pass_exact { Some(format!("single-pass patch mismatch: {:?}", patched_once.err())) }
            else { None };

        outcomes.push(CaseOutcome {
            id: case.id, category: case.category, initially_broken, healed_ok: report.healed_valid,
            single_pass_patch_exact: single_pass_exact, fix_count: report.fixes.len(), rounds: report.rounds, failure_detail,
        });
    }

    let total_cases = LLM_BROKEN_CORPUS_50.len();
    CorpusBenchmarkReport {
        total_cases, initially_broken_cases, healed_cases, single_pass_exact_cases,
        heal_rate_pct: (healed_cases as f64 / total_cases as f64) * 100.0,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        outcomes,
    }
}
