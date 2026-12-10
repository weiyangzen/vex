use std::fs;
use std::path::PathBuf;
use std::process::Command;

use vuro_ts_migrate::{migrate_and_verify, MigrationOptions};

fn assert_verified_zero_errors(name: &str, out: &vuro_ts_migrate::MigrationOutput) {
    let ver = out.verification.as_ref().expect("verification must be present");
    assert!(
        ver.ok && ver.error_count == 0,
        "case `{}` failed vuro-frontend check ({} errors):\n{}\n--- emitted .vuro ---\n{}",
        name,
        ver.error_count,
        ver.diagnostics_summary.join("\n"),
        out.vuro_source
    );
    assert!(out.report.verified, "case `{}` report.verified should be true", name);
    assert_eq!(out.report.frontend_error_count, 0);
    assert!(
        out.report.unsupported_dynamic_constructs.is_empty(),
        "case `{}` unexpectedly flagged dynamic constructs: {:?}",
        name,
        out.report.unsupported_dynamic_constructs
    );
    // Verify exact traceability line mapping against emitted .vuro lines!
    let lines: Vec<&str> = out.vuro_source.lines().collect();
    for row in &out.report.traceability_rows {
        assert!(row.vuro_line >= 1, "traceability row `{}` missing vuro_line", row.vuro_symbol);
        let emitted = lines
            .get((row.vuro_line - 1) as usize)
            .unwrap_or_else(|| panic!("vuro_line {} out of bounds for {}", row.vuro_line, row.vuro_symbol));
        let expected_prefix = format!("{} {}", row.vuro_kind, row.vuro_symbol);
        assert!(
            emitted.trim_start().starts_with(&expected_prefix),
            "traceability line mismatch for `{}`: line {} was `{}`, expected prefix `{}`",
            row.vuro_symbol,
            row.vuro_line,
            emitted,
            expected_prefix
        );
    }
}

#[test]
fn test_physics_body_soa_pipelines() {
    let ts = r#"
export interface Body {
    active: boolean;
    mass: number;
    px: number;
    py: number;
    vx: number;
    vy: number;
}

export function stepBodies(bodies: Body[], dt: number, drag: number): void {
    for (let i = 0; i < bodies.length; i++) {
        const b = bodies[i];
        if (b.active) {
            b.vx = b.vx * drag;
            b.vy = b.vy * drag;
            b.px += b.vx * dt;
            b.py += b.vy * dt;
        }
    }
}

export function totalKineticEnergy(bodies: Body[]): number {
    return bodies
        .filter(b => b.active && b.mass > 0)
        .map(b => 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .reduce((acc, ke) => acc + ke, 0);
}

export function activeBodyCount(bodies: Body[]): number {
    return bodies.filter(b => b.active).length;
}

export function spawnBody(bodies: Body[], mass: number, px: number, py: number): void {
    bodies.push({ active: true, mass, px, py, vx: 0, vy: 0 });
}
"#;

    let opts = MigrationOptions {
        source_name: "physics_bodies.ts".into(),
        module_path: "physics::bodies".into(),
    };
    let out = migrate_and_verify(ts, &opts);
    assert_verified_zero_errors("physics_body_soa", &out);

    assert!(out.vuro_source.contains("module physics::bodies;"));
    assert!(out.vuro_source.contains("bodies: inout Table<Body>"));
    assert!(out.vuro_source.contains(".where(b -> b.active).update(b -> {"));
    assert!(out.vuro_source.contains(".where(b -> b.active && b.mass > 0.0f64).map("));
    assert!(out.vuro_source.contains(".sum(ke -> ke)"));
    assert!(out.vuro_source.contains(".where(b -> b.active).count()"));
    assert!(out.vuro_source.contains("bodies.push(Body {"));
    assert!(out.report.soa_promotions.len() >= 3);
    assert!(out.report.effect_inferences.iter().all(|e| e.inferred_effect == "pure"));
}

#[test]
fn test_ecs_entity_graph_pool_handle() {
    let ts = r#"
export interface Entity {
    id: number;
    hp: number;
    parent: Entity | null;
}

export function spawnEntity(
    world: Map<number, Entity>,
    id: number,
    hp: number,
    parent: Entity | null
): number {
    const e: Entity = { id, hp, parent };
    world.set(id, e);
    return id;
}

export function getEntityHp(world: Map<number, Entity>, entityId: number): number {
    const e = world.get(entityId);
    if (e !== undefined) {
        return e.hp;
    }
    return 0;
}

export function getEntityHpGuard(world: Map<number, Entity>, entityId: number): number {
    const e = world.get(entityId);
    if (e === undefined) {
        return 0;
    }
    return e.hp;
}

export function despawnEntity(world: Map<number, Entity>, entityId: number): boolean {
    return world.delete(entityId);
}

export function entityCount(world: Map<number, Entity>): number {
    return world.size;
}

export function nonFlatSliceLen(nodes: Entity[]): number {
    return nodes.length;
}
"#;

    let opts = MigrationOptions {
        source_name: "ecs_graph.ts".into(),
        module_path: "ecs::graph".into(),
    };
    let out = migrate_and_verify(ts, &opts);
    assert_verified_zero_errors("ecs_entity_graph_pool_handle", &out);

    assert!(out.vuro_source.contains("parent: Option<Handle<Entity> >"));
    assert!(out.vuro_source.contains("world: inout Pool<Entity>"));
    assert!(out.vuro_source.contains("nodes: Slice<Entity>"));
    assert!(out.vuro_source.contains("-> Handle<Entity>"));
    assert!(out.vuro_source.contains("world.alloc(e)"));
    assert!(out.vuro_source.contains("match e_opt {"));
    assert!(out.vuro_source.contains("world.free(entityId)"));
    assert!(out.vuro_source.contains("world.len()"));
    assert!(!out.report.pool_promotions.is_empty());
    assert!(out
        .report
        .pool_promotions
        .iter()
        .any(|p| p.rewritten_fields.iter().any(|f| f.contains("Option<Handle<Entity>>"))));
}

#[test]
fn test_financial_pricing_reducer_and_float64array() {
    let ts = r#"
export type Dollars = number;

export interface Position {
    active: boolean;
    shares: number;
    price: Dollars;
    beta: number;
}

export function portfolioValue(positions: Position[], minPrice: Dollars): Dollars {
    return positions
        .filter(p => p.active && p.price >= minPrice)
        .map(p => p.shares * p.price)
        .reduce((acc, val) => acc + val, 100.0);
}

export function weightedSignal(values: Float64Array, weights: Float64Array): number {
    let total = 0.0;
    const n = values.length < weights.length ? values.length : weights.length;
    for (let i = 0; i < n; i++) {
        total += values[i] * weights[i];
    }
    return total;
}

export function riskAdjustedReturn(raw: number, vol: number): number {
    const denom = Math.max(Math.sqrt(Math.abs(vol)), 0.0001);
    return raw / denom;
}
"#;

    let opts = MigrationOptions {
        source_name: "pricing.ts".into(),
        module_path: "finance::pricing".into(),
    };
    let out = migrate_and_verify(ts, &opts);
    assert_verified_zero_errors("financial_pricing", &out);

    assert!(out.vuro_source.contains("positions: Table<Position>"));
    assert!(out.vuro_source.contains("values: Slice<f64>"));
    assert!(out.vuro_source.contains("100.0f64 + positions.where("));
    assert!(out.vuro_source.contains("for i in 0u64..n"));
    assert!(out.vuro_source.contains("fn math_sqrt("));
    assert!(out.report.effect_inferences.iter().all(|e| e.inferred_effect == "pure"));
}

#[test]
fn test_async_io_effect_lattice_inference() {
    let ts = r#"
export function computeScore(base: number, bonus: number): number {
    return base * 1.5 + bonus;
}

export function logMetric(label: string, score: number): void {
    console.log(label);
    console.log(score);
}

export function orchestrateIo(label: string, base: number): number {
    const s = computeScore(base, 2.5);
    logMetric(label, s);
    return s;
}

export async function handleRequest(url: string, base: number, bonus: number): Promise<number> {
    const payload = await fetch(url);
    const score = computeScore(base, bonus);
    logMetric(payload, score);
    return score;
}
"#;

    let opts = MigrationOptions {
        source_name: "service.ts".into(),
        module_path: "net::service".into(),
    };
    let out = migrate_and_verify(ts, &opts);
    assert_verified_zero_errors("async_io_service", &out);

    let eff_of = |name: &str| -> String {
        out.report
            .effect_inferences
            .iter()
            .find(|e| e.fn_name == name)
            .map(|e| e.inferred_effect.clone())
            .unwrap_or_default()
    };
    assert_eq!(eff_of("computeScore"), "pure");
    assert_eq!(eff_of("logMetric"), "io");
    assert_eq!(eff_of("orchestrateIo"), "io");
    assert_eq!(eff_of("handleRequest"), "async");
    assert!(out.vuro_source.contains("effect(pure)"));
    assert!(out.vuro_source.contains("effect(io)"));
    assert!(out.vuro_source.contains("effect(async)"));
}

#[test]
fn test_class_particle_float32_while_and_keyword_hygiene() {
    let ts = r#"
export class Particle {
    x: number;
    y: number;
    energy: number;
    constructor(x: number, y: number, energy: number) {
        this.x = x;
        this.y = y;
        this.energy = energy;
    }
}

export function makeParticle(x: number, y: number, match: number): Particle {
    return new Particle(x, y, match);
}

export function decayBuffer(buf: Float32Array, limit: number): number {
    let i = 0;
    let sum = 0.0;
    while (i < buf.length && i < limit) {
        if (buf[i] > 0.0) {
            sum += buf[i];
        } else {
            sum -= buf[i];
        }
        i += 1;
    }
    return sum;
}
"#;

    let opts = MigrationOptions {
        source_name: "particles.ts".into(),
        module_path: "sim::particles".into(),
    };
    let out = migrate_and_verify(ts, &opts);
    assert_verified_zero_errors("class_particle_float32", &out);

    assert!(out.vuro_source.contains("struct Particle {"));
    assert!(out.vuro_source.contains("match_v: f64"));
    assert!(out.vuro_source.contains("buf: Slice<f32>"));
    assert!(out.vuro_source.contains("-> f32"));
    assert!(out.vuro_source.contains("0.0f32"));
}

#[test]
fn test_dynamic_constructs_rejected_cleanly() {
    let ts = r#"
export function unsafeRunner(code: string, env: any): number {
    let acc = 0;
    with (env) {
        acc = eval(code);
    }
    const p = new Proxy(env, {});
    const f = new Function("x", "return x;");
    return acc;
}
"#;

    let opts = MigrationOptions {
        source_name: "dynamic_bad.ts".into(),
        module_path: "unsafe_mod::runner".into(),
    };
    let out = migrate_and_verify(ts, &opts);
    assert!(out.has_unsupported_dynamic());
    assert!(!out.report.verified);

    let kinds: Vec<&str> = out
        .report
        .unsupported_dynamic_constructs
        .iter()
        .map(|d| d.kind.as_str())
        .collect();
    assert!(kinds.contains(&"with_statement"), "missing with_statement in {:?}", kinds);
    assert!(kinds.contains(&"eval_call"), "missing eval_call in {:?}", kinds);
    assert!(kinds.contains(&"proxy_constructor"), "missing proxy_constructor in {:?}", kinds);
    assert!(kinds.contains(&"function_constructor"), "missing function_constructor in {:?}", kinds);

    for d in &out.report.unsupported_dynamic_constructs {
        assert!(d.ts_line >= 1);
        assert!(!d.remediation.is_empty());
    }

    let report_json = out.report.to_json();
    assert!(report_json.contains("\"schema_version\": \"vuro-migrate-report/v1\""));
    assert!(report_json.contains("\"unsupported_dynamic_constructs\""));
    assert!(report_json.contains("\"eval_call\""));
}

#[test]
fn test_real_w4_ecs_soa_mjs_absorption() {
    let w4_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../benchmarks/v8/W4_ecs_soa.mjs");
    let ts_src = fs::read_to_string(&w4_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", w4_path.display(), e));

    let opts = MigrationOptions {
        source_name: "benchmarks/v8/W4_ecs_soa.mjs".into(),
        module_path: "benchmarks::w4_ecs_soa".into(),
    };
    let out = migrate_and_verify(&ts_src, &opts);
    assert_verified_zero_errors("real_W4_ecs_soa_mjs", &out);

    assert!(out.vuro_source.contains("struct Body {"));
    assert!(out.vuro_source.contains("active: bool,"));
    assert!(out.vuro_source.contains("bodies: inout Table<Body>"));
    assert!(out.vuro_source.contains("bodies.where(b -> b.active).update(b -> {"));
    assert!(out.vuro_source.contains(".sum(v -> v)"));
    assert!(out.vuro_source.contains(".count()"));
    assert!(!out.report.soa_promotions.is_empty());
    assert!(out
        .report
        .soa_promotions
        .iter()
        .any(|p| p.fused_pipelines.iter().any(|f| f.contains(".update"))));
}

#[test]
fn test_cli_verify_and_report_json() {
    let bin = env!("CARGO_BIN_EXE_vuro-migrate");
    let tmp_dir = std::env::temp_dir().join(format!("vuro_mig_cli_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp_dir);

    let in_ts = tmp_dir.join("sim.ts");
    let out_vx = tmp_dir.join("sim.vuro");
    let rep_json = tmp_dir.join("sim.report.json");
    fs::write(
        &in_ts,
        r#"
export interface Vec2 { x: number; y: number; active: boolean; }
export function sumX(items: Vec2[]): number {
    return items.filter(v => v.active).map(v => v.x).reduce((a, b) => a + b, 0);
}
"#,
    )
    .unwrap();

    let status = Command::new(bin)
        .args([
            in_ts.to_str().unwrap(),
            "-o",
            out_vx.to_str().unwrap(),
            "--report",
            rep_json.to_str().unwrap(),
            "--verify",
        ])
        .output()
        .expect("failed to execute vuro-migrate");
    assert!(
        status.status.success(),
        "CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(stdout.contains("MIGRATE_OK"));
    assert!(stdout.contains("VERIFY_OK"));

    let vx_text = fs::read_to_string(&out_vx).unwrap();
    assert!(vx_text.contains("Table<Vec2>"));
    let report_text = fs::read_to_string(&rep_json).unwrap();
    assert!(report_text.contains("\"verified\": true"));
    assert!(report_text.contains("\"frontend_error_count\": 0"));

    // Verify dynamic eval rejection returns exit code 2 and still writes JSON report!
    let bad_ts = tmp_dir.join("bad.ts");
    let bad_vx = tmp_dir.join("bad.vuro");
    let bad_rep = tmp_dir.join("bad.report.json");
    fs::write(&bad_ts, "export function f(s: string): number { return eval(s); }\n").unwrap();
    let bad_out = Command::new(bin)
        .args([
            bad_ts.to_str().unwrap(),
            "-o",
            bad_vx.to_str().unwrap(),
            "--report",
            bad_rep.to_str().unwrap(),
            "--verify",
        ])
        .output()
        .expect("failed to execute vuro-migrate on bad.ts");
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_report_text = fs::read_to_string(&bad_rep).unwrap();
    assert!(bad_report_text.contains("\"eval_call\""));

    let _ = fs::remove_dir_all(&tmp_dir);
}
