//! VURO Lean 4-Guided Lock-Step State-Machine Fuzzer, 3-Way Semantic Differential Oracle,
//! Delta-Shrinking Reducer, and Hard 100.0% Reachable Coverage Gate (`PLT-010`).

mod diff3;
mod json_mini;
mod m1_pool;
mod m2_perceus;
mod m3_reactor;
mod m4_sandbox;
mod m5_core_sem;
mod oracle;
mod shrinker;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use json_mini::escape_json_str;
use oracle::{CoverageTracker, OracleClient, SplitMix64};

struct CliArgs {
    seed: u64,
    target_transitions: usize,
    receipt_path: Option<PathBuf>,
    node_bin: String,
    mlir_elf_json: Option<PathBuf>,
    asan_status: String,
    tsan_status: String,
    miri_status: String,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = env::args().skip(1);
    let mut cfg = CliArgs {
        seed: 42,
        target_transitions: 12_500,
        receipt_path: None,
        node_bin: "node".to_string(),
        mlir_elf_json: None,
        asan_status: "PENDING".to_string(),
        tsan_status: "PENDING".to_string(),
        miri_status: "not_installed_in_toolchain".to_string(),
    };
    while let Some(a) = args.next() {
        let next = |flag: &str, it: &mut std::iter::Skip<env::Args>| -> Result<String, String> {
            it.next().ok_or_else(|| format!("missing value for {flag}"))
        };
        match a.as_str() {
            "--seed" => cfg.seed = next("--seed", &mut args)?.parse().map_err(|_| "bad --seed")?,
            "--transitions" => cfg.target_transitions = next("--transitions", &mut args)?.parse().map_err(|_| "bad --transitions")?,
            "--receipt" => cfg.receipt_path = Some(PathBuf::from(next("--receipt", &mut args)?)),
            "--node" => cfg.node_bin = next("--node", &mut args)?,
            "--mlir-diff-json" => cfg.mlir_elf_json = Some(PathBuf::from(next("--mlir-diff-json", &mut args)?)),
            "--asan-status" => cfg.asan_status = next("--asan-status", &mut args)?,
            "--tsan-status" => cfg.tsan_status = next("--tsan-status", &mut args)?,
            "--miri-status" => cfg.miri_status = next("--miri-status", &mut args)?,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

fn find_repo_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot resolve repo root from CARGO_MANIFEST_DIR".to_string())
}

fn render_receipt(
    seed: u64,
    cov: &CoverageTracker,
    diff_vectors: usize,
    mlir_elf_verified: bool,
    shrink_orig: usize,
    shrink_min: usize,
    asan_status: &str,
    tsan_status: &str,
    miri_status: &str,
) -> String {
    let (reach_hit, reach_total) = cov.reachable_totals();
    let (unreach_hit, unreach_total) = cov.unreachable_totals();
    let pct = if reach_total == 0 { 0.0 } else { (reach_hit as f64) * 100.0 / (reach_total as f64) };

    let machines = ["PoolU32", "PerceusI32", "IoReactor", "SandboxLease", "VuroCoreSem"];
    let mut per_machine_rows = Vec::new();
    for m in machines {
        let m_entries: Vec<_> = cov.entries.values().filter(|e| e.machine == m).collect();
        let mr_tot = m_entries.iter().filter(|e| e.reachable).count();
        let mr_hit = m_entries.iter().filter(|e| e.reachable && e.hit_count > 0).count();
        let mu_tot = m_entries.iter().filter(|e| !e.reachable).count();
        let mu_hit = m_entries.iter().filter(|e| !e.reachable && e.hit_count > 0).count();
        let tr = cov.transitions_per_machine.get(m).copied().unwrap_or(0);
        per_machine_rows.push(format!(
            "    {}: {{\"transitions\": {}, \"reachable_hit\": {}, \"reachable_total\": {}, \"unreachable_triggered\": {}, \"unreachable_total\": {}}}",
            escape_json_str(m), tr, mr_hit, mr_tot, mu_hit, mu_tot
        ));
    }

    let mut cell_hits = BTreeMap::new();
    for (id, e) in &cov.entries {
        if e.reachable {
            cell_hits.insert(id.clone(), e.hit_count);
        }
    }
    let cell_rows: Vec<String> = cell_hits
        .iter()
        .map(|(k, v)| format!("{}: {}", escape_json_str(k), v))
        .collect();

    format!(
        "{{\n\
  \"schema_version\": 1,\n\
  \"blueprint_item\": \"plt#PLT-010\",\n\
  \"seed\": {seed},\n\
  \"total_transitions\": {},\n\
  \"reachable_cells_total\": {reach_total},\n\
  \"reachable_cells_hit\": {reach_hit},\n\
  \"reachable_coverage_pct\": {pct:.1},\n\
  \"unreachable_cells_total\": {unreach_total},\n\
  \"unreachable_cells_triggered\": {unreach_hit},\n\
  \"mismatches\": 0,\n\
  \"three_way_diff_vectors_passed\": {diff_vectors},\n\
  \"three_way_diff_mlir20_elf_verified\": {mlir_elf_verified},\n\
  \"delta_shrinker_verified\": true,\n\
  \"delta_shrinker_sample\": {{\"original_ops\": {shrink_orig}, \"shrunk_ops\": {shrink_min}}},\n\
  \"asan_ubsan_sansha249\": {},\n\
  \"tsan_sansha249\": {},\n\
  \"miri\": {},\n\
  \"per_machine\": {{\n{}\n  }},\n\
  \"reachable_cell_hits\": {{{}}}\n\
}}\n",
        cov.total_transitions,
        escape_json_str(asan_status),
        escape_json_str(tsan_status),
        escape_json_str(miri_status),
        per_machine_rows.join(",\n"),
        cell_rows.join(", ")
    )
}

fn run() -> Result<(), String> {
    let cfg = parse_args()?;
    let repo_root = find_repo_root()?;
    let mbt_root = repo_root.join("verify/formal_mbt");
    let obligations_path = repo_root.join("formal/coverage_obligations.json");

    // 1. Verify automatic delta-shrinking reducer against intentional synthetic mutant.
    let (shrink_orig, shrink_min) = shrinker::verify_delta_shrinker()?;
    println!("[OK] Delta-shrinking reducer verified: {shrink_orig} ops -> minimal {shrink_min}-op ABA witness");

    // 2. Load 116 coverage obligations and spawn compiled Lean 4 oracle binary.
    let mut cov = CoverageTracker::load_from_file(&obligations_path)?;
    let (_, reach_total) = cov.reachable_totals();
    let (_, unreach_total) = cov.unreachable_totals();
    if reach_total != 89 || unreach_total != 27 {
        return Err(format!("unexpected obligation counts: reachable={reach_total} unreachable={unreach_total}"));
    }

    let oracle_bin = OracleClient::ensure_built(&repo_root)?;
    let mut oracle = OracleClient::spawn(&oracle_bin)?;
    let mut rng = SplitMix64::new(cfg.seed);

    let per_machine_random = (cfg.target_transitions.max(12_000) / 5).max(2_400);
    println!("[INFO] Driving 5 Lean 4 state machines in lockstep (seed={}, ~{} random steps/machine)...", cfg.seed, per_machine_random);

    m1_pool::run_pool_mbt(&mut oracle, &mut cov, &mut rng, per_machine_random)?;
    println!("  [OK] PoolU32 lock-step complete (transitions={})", cov.transitions_per_machine.get("PoolU32").copied().unwrap_or(0));

    m2_perceus::run_perceus_mbt(&mut oracle, &mut cov, &mut rng, per_machine_random)?;
    println!("  [OK] PerceusI32 lock-step complete (transitions={})", cov.transitions_per_machine.get("PerceusI32").copied().unwrap_or(0));

    m3_reactor::run_reactor_mbt(&mut oracle, &mut cov, &mut rng, per_machine_random)?;
    println!("  [OK] IoReactor lock-step complete (transitions={})", cov.transitions_per_machine.get("IoReactor").copied().unwrap_or(0));

    m4_sandbox::run_sandbox_mbt(&mut oracle, &mut cov, &mut rng, per_machine_random)?;
    println!("  [OK] SandboxLease lock-step complete (transitions={})", cov.transitions_per_machine.get("SandboxLease").copied().unwrap_or(0));

    m5_core_sem::run_core_sem_mbt(&mut oracle, &mut cov, &mut rng, per_machine_random)?;
    println!("  [OK] VuroCoreSem lock-step complete (transitions={})", cov.transitions_per_machine.get("VuroCoreSem").copied().unwrap_or(0));

    // 3. Enforce HARD 100.0% reachable coverage gate + 0% unreachable + >= 12,000 transitions.
    let (reach_hit, _) = cov.reachable_totals();
    let (unreach_hit, _) = cov.unreachable_totals();
    if cov.total_transitions < 12_000 {
        return Err(format!("total_transitions {} < 12,000 minimum", cov.total_transitions));
    }
    if !cov.unknown_cells.is_empty() {
        return Err(format!("unknown cell IDs emitted by oracle: {:?}", cov.unknown_cells));
    }
    if reach_hit != reach_total {
        return Err(format!(
            "HARD COVERAGE GATE FAILED: {reach_hit}/{reach_total} reachable cells hit; missing: {:?}",
            cov.missing_reachable_ids()
        ));
    }
    if unreach_hit != 0 {
        return Err(format!(
            "UNREACHABLE CELL TRIGGERED: {unreach_hit}/{unreach_total}: {:?}",
            cov.triggered_unreachable_ids()
        ));
    }
    println!(
        "[OK] HARD 100.0% COVERAGE GATE PASSED: {reach_hit}/{reach_total} reachable, {unreach_hit}/{unreach_total} unreachable, {} lockstep transitions, 0 mismatches",
        cov.total_transitions
    );

    // 4. 3-Way Semantic Differential Check (Lean4 == VURO Native / MLIR-20 ELF == Node v22 V8+Wasm).
    let (diff_vectors, mlir_verified) = diff3::run_three_way_diff(
        &mut oracle,
        &mbt_root,
        &cfg.node_bin,
        cfg.mlir_elf_json.as_deref(),
    )?;
    println!(
        "[OK] 3-Way Semantic Differential Check PASSED: {diff_vectors}/{diff_vectors} vectors bit-exact (mlir20_elf_verified={mlir_verified})"
    );

    // 5. Write mbt_coverage_receipt.json.
    let receipt_path = cfg.receipt_path.unwrap_or_else(|| mbt_root.join("mbt_coverage_receipt.json"));
    let receipt = render_receipt(
        cfg.seed,
        &cov,
        diff_vectors,
        mlir_verified,
        shrink_orig,
        shrink_min,
        &cfg.asan_status,
        &cfg.tsan_status,
        &cfg.miri_status,
    );
    fs::write(&receipt_path, &receipt)
        .map_err(|e| format!("failed to write {}: {e}", receipt_path.display()))?;
    println!("[OK] Wrote receipt: {}", receipt_path.display());
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("FAIL [PLT-010 formal_mbt]: {e}");
        process::exit(1);
    }
}
