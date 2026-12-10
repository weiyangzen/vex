use std::sync::Arc;
use vuro_frontend::{
    check_sources, compile_workspace, generate_synthetic_workspace, CompileConfig, Effect,
    InternPool, TypeId,
};

fn codes_of(diags: &[vuro_frontend::Diagnostic]) -> Vec<&'static str> {
    diags.iter().map(|d| d.code).collect()
}

#[test]
fn canonical_spec_step_bodies_passes_cleanly() {
    let src = r#"
module physics::integrator;

/* Nested /* block comment */ sanity check */
struct Body {
    x: f64,
    y: f64,
    vx: f64,
    vy: f64,
    mass: f64,
}

fn step_bodies(bodies: inout Table<Body>, dt: f64) -> f64
    effect(pure)
    pre(dt > 0.0)
    post(ke -> ke >= 0.0)
{
    bodies.where(b -> b.mass > 0.0).update(b -> {
        b.x += b.vx * dt;
        b.y += b.vy * dt;
    });
    let ke: f64 = bodies
        .where(b -> b.mass > 0.0)
        .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .sum(v -> v);
    let alive: u64 = bodies.where(b -> b.mass > 0.0).count();
    if alive == 0u64 {
        return 0.0;
    }
    return ke;
}
"#;
    let out = check_sources(vec![("examples/sim.vuro".into(), src.into())]);
    assert!(
        !out.has_errors(),
        "expected zero diagnostics, got: {}",
        out.diagnostics_json()
    );
    assert_eq!(out.program.structs.len(), 1);
    let body = &out.program.structs[0];
    assert_eq!(body.size, 40); // 5 * f64 = 40 bytes C-ABI
    assert_eq!(body.align, 8);
    assert!(body.is_flat);
    assert_eq!(out.program.functions.len(), 1);
    assert_eq!(out.program.functions[0].effect, Effect::Pure);
    assert_eq!(out.program.modules[0].fn_bodies[0].pipeline_count, 7);
}

#[test]
fn pool_handle_match_and_numeric_suffixes() {
    let src = r#"
module mem::graph;

struct Node {
    id: u32,
    weight: f32,
    next: Handle<Node>,
}

fn touch_pool(pool: inout Pool<Node>, h: Handle<Node>, arena: inout Arena, s: Slice<i64>) -> i64
    effect(pure)
{
    let flag: u32 = 0xFFu32;
    let mask: i32 = 0b1010i32;
    let zero_f: f32 = 0.0f32;
    let big: i64 = 1_000_000i64;
    let greeting: str = "hello\n\t\u{2603}";
    let mut acc: i64 = big;
    let slen: u64 = s.len();
    if slen > 0u64 && flag > 0u32 && mask > 0i32 && zero_f == 0.0f32 {
        acc += s[0u64];
    }
    let found: Option<Node> = pool.get(h);
    match found {
        some(n) -> {
            let h2: Handle<Node> = pool.alloc(Node { id: n.id, weight: n.weight + 1.0f32, next: h });
            let ok: bool = pool.free(h2);
            if ok && greeting != "" {
                acc += 1i64;
            }
        },
        none -> {
            let empty_opt: Option<Node> = none;
            match empty_opt {
                some(v) -> { acc += 2i64; },
                none -> { acc += 0i64; },
            }
        },
    }
    return acc;
}
"#;
    let out = check_sources(vec![("mem/graph.vuro".into(), src.into())]);
    assert!(
        !out.has_errors(),
        "expected zero diagnostics, got: {}",
        out.diagnostics_json()
    );
    let node = &out.program.structs[0];
    // u32 (0..4), f32 (4..8), Handle<Node> (8..16) -> C-ABI size 16, align 8, flat=true
    assert_eq!(node.size, 16);
    assert_eq!(node.align, 8);
    assert!(node.is_flat);
}

#[test]
fn lex_and_parse_zero_sugar_diagnostics() {
    let src = r#"
module bad::syntax;

fn missing_effect(x: i64) -> i64 {
    let missing_type = 42;
    return x;
}
"#;
    let out = check_sources(vec![("bad/syntax.vuro".into(), src.into())]);
    let codes = codes_of(&out.diagnostics);
    assert!(codes.contains(&"VURO1003"), "expected VURO1003, got {:?}", codes);
    assert!(codes.contains(&"VURO1002"), "expected VURO1002, got {:?}", codes);

    let bad_lex = "module bad::lex;\n/* unterminated /* nested */\n";
    let out2 = check_sources(vec![("bad/lex.vuro".into(), bad_lex.into())]);
    assert!(codes_of(&out2.diagnostics).contains(&"VURO1004"));
}

#[test]
fn acyclic_dag_detects_import_cycle_deterministically() {
    let inputs = vec![
        (
            "a.vuro".into(),
            "module pkg::a;\nimport pkg::b;\nstruct A { x: i64 }\n".into(),
        ),
        (
            "b.vuro".into(),
            "module pkg::b;\nimport pkg::c;\nstruct B { y: i64 }\n".into(),
        ),
        (
            "c.vuro".into(),
            "module pkg::c;\nimport pkg::a;\nstruct C { z: i64 }\n".into(),
        ),
    ];
    let out = check_sources(inputs);
    let cycle_diag = out
        .diagnostics
        .iter()
        .find(|d| d.code == "VURO2001")
        .expect("expected VURO2001 cycle error");
    assert!(cycle_diag.counterexample.is_some());
    assert!(cycle_diag.message.contains("pkg::a"));
    assert!(cycle_diag.message.contains("pkg::b"));
    assert!(cycle_diag.message.contains("pkg::c"));
    assert_eq!(cycle_diag.related.len(), 3);
}

#[test]
fn mvs_exclusivity_rejects_overlap_and_allows_disjoint_sibling_fields() {
    let src = r#"
module mvs::test;

struct Pair {
    left: f64,
    right: f64,
}

fn swap(a: inout f64, b: inout f64) -> void effect(pure) {
    let t: f64 = a;
    a = b;
    b = t;
}

fn mix(a: inout Pair, b: f64) -> void effect(pure) {
    a.left += b;
}

fn ok_disjoint(p: inout Pair) -> void effect(pure) {
    // Disjoint sibling fields MUST be accepted (C-MVS compliance).
    swap(inout p.left, inout p.right);
    // Non-lexical sequential read then mutation MUST be accepted.
    let snapshot: f64 = p.left;
    mix(inout p, snapshot);
}

fn bad_overlap(p: inout Pair) -> void effect(pure) {
    // 1. Overlapping (inout, inout) on identical path -> VURO4001
    swap(inout p.left, inout p.left);
    // 2. Overlapping (inout ancestor, let descendant) -> VURO4001
    mix(inout p, p.left);
    // 3. Missing call-site inout marker -> VURO4003
    swap(p.left, inout p.right);
    // 4. Reassignment to immutable binding -> VURO4002
    let imm: f64 = 1.0;
    imm = 2.0;
}
"#;
    let out = check_sources(vec![("mvs/test.vuro".into(), src.into())]);
    let codes = codes_of(&out.diagnostics);
    let v4001 = codes.iter().filter(|&&c| c == "VURO4001").count();
    assert_eq!(v4001, 2, "expected exactly 2 VURO4001 errors, got {:?}", codes);
    assert!(codes.contains(&"VURO4002"), "expected VURO4002, got {:?}", codes);
    assert!(codes.contains(&"VURO4003"), "expected VURO4003, got {:?}", codes);
    // Ensure ok_disjoint had zero diagnostics
    for d in &out.diagnostics {
        let sf = &out.program.sources[0];
        let line = sf.resolve_span(d.span).start_line;
        assert!(line >= 28, "unexpected diagnostic in ok_disjoint at line {}: {}", line, d.message);
    }
}

#[test]
fn effect_lattice_and_pipeline_purity_enforced() {
    let src = r#"
module eff::test;

struct Row { x: f64 }

fn pure_fn(v: f64) -> f64 effect(pure) { return v + 1.0; }
fn io_fn(v: f64) -> f64 effect(io) { return pure_fn(v); }
fn async_fn(v: f64) -> f64 effect(async) { return io_fn(v); }

fn bad_pure_calls_io(v: f64) -> f64 effect(pure) {
    return io_fn(v);
}

fn bad_io_calls_async(v: f64) -> f64 effect(io) {
    return async_fn(v);
}

fn bad_pipeline_impure(rows: inout Table<Row>) -> void effect(io) {
    let mut external: f64 = 0.0;
    rows.where(r -> io_fn(r.x) > 0.0).update(r -> {
        external += r.x;
        r.x += 1.0;
    });
}
"#;
    let out = check_sources(vec![("eff/test.vuro".into(), src.into())]);
    let codes = codes_of(&out.diagnostics);
    let v5001 = codes.iter().filter(|&&c| c == "VURO5001").count();
    assert_eq!(v5001, 2, "expected 2 VURO5001 errors, got {:?}", codes);
    assert!(codes.contains(&"VURO5002"), "expected VURO5002, got {:?}", codes);
    assert!(codes.contains(&"VURO5003"), "expected VURO5003, got {:?}", codes);
}

#[test]
fn contracts_type_table_field_and_pool_safety_checked() {
    let src = r#"
module checks::all;

struct GoodRow { x: f64 }
struct BadRow { nested: Option<f64> }
struct A { v: i32 }
struct B { v: i32 }

fn io_pred() -> bool effect(io) { return true; }

fn bad_contracts(x: i32) -> i32
    effect(io)
    pre(io_pred())
    pre(42i32)
    post(r -> false)
{
    let bad_cast: i64 = x;
    if x {
        return x;
    }
    return x;
}

fn bad_containers(
    t_bad: Table<BadRow>,
    t_imm: Table<GoodRow>,
    p_imm: Pool<A>,
    hb: Handle<B>
) -> void effect(pure) {
    let _bad_field: f64 = t_imm.sum(r -> r.nonexistent);
    t_imm.update(r -> { r.x += 1.0; });
    let _g: Option<A> = p_imm.get(hb);
    let _f: bool = p_imm.free(hb);
}
"#;
    let out = check_sources(vec![("checks/all.vuro".into(), src.into())]);
    let codes = codes_of(&out.diagnostics);
    for expected in [
        "VURO3001", "VURO3002", "VURO3003", "VURO6001", "VURO6002", "VURO6003", "VURO7001", "VURO7002",
        "VURO7003",
    ] {
        assert!(
            codes.contains(&expected),
            "expected {} in diagnostics, got {:?}",
            expected,
            codes
        );
    }
}

#[test]
fn intern_pool_32_thread_lock_free_stress() {
    let pool = Arc::new(InternPool::new());
    let num_threads = 32usize;
    let per_thread = 2_000usize;

    let mut handles = Vec::with_capacity(num_threads);
    for tid in 0..num_threads {
        let p = Arc::clone(&pool);
        handles.push(std::thread::spawn(move || {
            let mut shared_ids = Vec::with_capacity(256);
            for k in 0..256 {
                let s = format!("shared_ident_{}", k);
                let id = p.intern_on_tid(tid, &s);
                assert_eq!(p.resolve(id), s);
                shared_ids.push(id);
            }
            for k in 0..per_thread {
                let s = format!("t{}_uniq_{}", tid, k);
                let id = p.intern_on_tid(tid, &s);
                assert_eq!(p.resolve(id), s);
                // Re-interning hits lock-free fast path and returns identical 32-bit SymId.
                assert_eq!(p.intern_on_tid(tid, &s), id);
            }
            shared_ids
        }));
    }

    let baseline = handles.remove(0).join().unwrap();
    for h in handles {
        let ids = h.join().unwrap();
        assert_eq!(
            ids, baseline,
            "32 threads must produce identical canonical SymIds for shared symbols"
        );
    }
}

#[test]
fn hundred_k_loc_parallel_throughput() {
    let sources = generate_synthetic_workspace(100, 100_000);
    let config = CompileConfig::default();
    let out = compile_workspace(sources, &config);

    assert!(
        !out.has_errors(),
        "100k-LOC synthetic workspace must check with 0 errors, got: {}",
        out.diagnostics_json()
    );
    assert_eq!(out.stats.module_count, 100);
    assert!(
        out.stats.total_lines >= 100_000,
        "expected >= 100k LOC, got {}",
        out.stats.total_lines
    );
    assert_eq!(out.stats.topo_waves, 3);
    assert_eq!(out.program.types.get(TypeId::F64), vuro_frontend::TypeKind::Prim(vuro_frontend::PrimType::F64));

    println!(
        "[100k-LOC TEST] modules={} loc={} threads={} waves={} parse={:.2}ms dag={:.2}ms env={:.2}ms check={:.2}ms total={:.2}ms",
        out.stats.module_count,
        out.stats.total_lines,
        out.stats.threads_used,
        out.stats.topo_waves,
        out.stats.parse_ms,
        out.stats.dag_ms,
        out.stats.env_ms,
        out.stats.check_ms,
        out.stats.total_ms
    );
    // Must complete well under the 1.5s W8 full compile budget (frontend alone < 0.5s).
    assert!(
        out.stats.total_ms < 500.0,
        "100k-LOC frontend took too long: {:.2} ms",
        out.stats.total_ms
    );
}

#[test]
fn dag_unresolved_duplicate_recursive_struct_and_missing_return() {
    let inputs = vec![
        (
            "m1.vuro".into(),
            r#"module dup::mod1;
import ghost::missing;

struct CycleA { b: CycleB }
struct CycleB { a: CycleA }

fn no_return(flag: bool) -> i64 effect(pure) {
    let x: i64 = 1i64;
    let x: i64 = 2i64;
    if flag {
        return x;
    }
}
"#
            .into(),
        ),
        (
            "m2.vuro".into(),
            "module dup::mod1;\nstruct Extra { v: i32 }\n".into(),
        ),
    ];
    let out = check_sources(inputs);
    let codes = codes_of(&out.diagnostics);
    assert!(codes.contains(&"VURO2002"), "expected VURO2002, got {:?}", codes);
    assert!(codes.contains(&"VURO2003"), "expected VURO2003, got {:?}", codes);
    assert!(codes.contains(&"VURO3004"), "expected VURO3004, got {:?}", codes);
    assert!(codes.contains(&"VURO3005"), "expected VURO3005, got {:?}", codes);
}

#[test]
fn diagnostics_deterministic_across_thread_counts() {
    let inputs = vec![
        ("a.vuro".into(), "module d::a;\nimport d::b;\nstruct A { x: i32 }\n".into()),
        ("b.vuro".into(), "module d::b;\nimport d::a;\nstruct B { y: i32 }\n".into()),
        (
            "c.vuro".into(),
            "module d::c;\nfn f() -> void effect(io) {}\nfn g() -> void effect(pure) { f(); }\n"
                .into(),
        ),
    ];
    let j1 = compile_workspace(inputs.clone(), &CompileConfig { threads: 1 }).diagnostics_json();
    let j8 = compile_workspace(inputs, &CompileConfig { threads: 8 }).diagnostics_json();
    assert_eq!(j1, j8, "diagnostics JSON must be byte-identical across thread counts");
}
