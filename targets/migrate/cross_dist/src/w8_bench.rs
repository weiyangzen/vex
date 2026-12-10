//! `W8` 100k-LOC Self-Compilation Benchmark & Statistical Receipt Verifier (`N=7` Trials).
//!
//! Executes fresh `vuro bench-w8` subprocesses in Dev (`-O0`) and Release (`-O3 -flto=thin`) modes
//! (100 modules, 100,828 LOC, 5,800 fns), computes sample mean, SD, and Student's t 95% CI,
//! asserts Dev upper 95% CI `< 1.5s` and Release upper 95% CI `< 6.0s`, and writes
//! `w8_cross_receipt_sansha249.json`.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use vuro_mlir_backend::TargetConfig;

use crate::{atomic_write_file, json_escape};

pub const W8_DEV_BUDGET_S: f64 = 1.5;
pub const W8_RELEASE_BUDGET_S: f64 = 6.0;
pub const W8_MIN_LOC: usize = 100_000;

#[derive(Debug, Clone)]
pub struct W8BenchConfig {
    pub trials: usize,
    pub modules: usize,
    pub target_loc: usize,
    pub threads: Option<usize>,
    pub vuro_bin: Option<PathBuf>,
    pub out_path: PathBuf,
    pub dev_budget_s: f64,
    pub release_budget_s: f64,
}

impl Default for W8BenchConfig {
    fn default() -> Self {
        Self {
            trials: 7, modules: 100, target_loc: 100_000, threads: None, vuro_bin: None,
            out_path: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("w8_cross_receipt_sansha249.json"),
            dev_budget_s: W8_DEV_BUDGET_S, release_budget_s: W8_RELEASE_BUDGET_S,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct W8Trial {
    pub trial_index: usize, pub mode: String, pub modules: usize, pub loc: usize, pub fns: usize,
    pub shards: usize, pub threads: usize, pub mlir_kb: usize, pub bin_kb: usize,
    pub fe_ms: f64, pub hir_ms: f64, pub backend_ms: f64, pub link_ms: f64, pub total_ms: f64, pub total_s: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct W8ModeStats {
    pub mode: String, pub trials_n: usize, pub t_critical_95: f64,
    pub mean_s: f64, pub sd_s: f64, pub se_s: f64,
    pub ci95_half_width_s: f64, pub ci95_lower_s: f64, pub ci95_upper_s: f64,
    pub min_s: f64, pub median_s: f64, pub max_s: f64,
    pub mean_fe_ms: f64, pub mean_hir_ms: f64, pub mean_backend_ms: f64, pub mean_link_ms: f64,
    pub budget_s: f64, pub passed: bool,
}

#[derive(Debug, Clone)]
pub struct W8Receipt {
    pub schema_version: String, pub host: String, pub host_triple: String, pub cpu_threads: usize,
    pub llvm_version: String, pub rustc_version: String,
    pub modules: usize, pub loc: usize, pub fns: usize, pub trials_n: usize,
    pub dev_trials: Vec<W8Trial>, pub release_trials: Vec<W8Trial>,
    pub dev_stats: W8ModeStats, pub release_stats: W8ModeStats, pub overall_passed: bool,
}

pub fn t_critical_95(df: usize) -> f64 {
    match df {
        0 => 0.0, 1 => 12.706_204_74, 2 => 4.302_652_73, 3 => 3.182_446_31,
        4 => 2.776_445_11, 5 => 2.570_581_84, 6 => 2.446_911_85, // N = 7
        7 => 2.364_624_25, 8 => 2.306_004_14, 9 => 2.262_157_16, 10 => 2.228_138_85,
        11..=15 => 2.144_786_69, 16..=29 => 2.045_229_64, _ => 1.959_963_98,
    }
}

pub fn parse_w8_stdout(stdout: &str, trial_index: usize) -> Result<W8Trial, String> {
    let line = stdout.lines().map(str::trim).find(|l| l.starts_with("[W8 "))
        .ok_or_else(|| format!("missing `[W8 ...]` line:\n{stdout}"))?;
    let end = line.find(']').ok_or_else(|| format!("malformed W8 header `{line}`"))?;
    let mode = line[4..end].trim().to_string();
    let kv: BTreeMap<&str, &str> = line[end + 1..].split_whitespace().filter_map(|t| t.split_once('=')).collect();
    let gu = |k| kv.get(k).ok_or_else(|| format!("missing `{k}`"))?.parse::<usize>().map_err(|_| format!("bad usize `{k}`"));
    let gf = |k| kv.get(k).ok_or_else(|| format!("missing `{k}`"))?.parse::<f64>().map_err(|_| format!("bad f64 `{k}`"));
    let total_ms = gf("total_ms")?;
    Ok(W8Trial {
        trial_index, mode, modules: gu("modules")?, loc: gu("loc")?, fns: gu("fns")?,
        shards: gu("shards")?, threads: gu("threads")?, mlir_kb: gu("mlir_kb")?, bin_kb: gu("bin_kb")?,
        fe_ms: gf("fe_ms")?, hir_ms: gf("hir_ms")?, backend_ms: gf("backend_ms")?, link_ms: gf("link_ms")?,
        total_ms, total_s: kv.get("total_s").and_then(|v| v.parse().ok()).unwrap_or(total_ms / 1000.0),
    })
}

pub fn compute_mode_stats(mode: &str, trials: &[W8Trial], budget_s: f64) -> Result<W8ModeStats, String> {
    let n = trials.len();
    if n == 0 { return Err(format!("0 trials for `{mode}`")); }
    let nf = n as f64;
    let mut vals: Vec<f64> = trials.iter().map(|t| t.total_ms / 1000.0).collect();
    let mean_s = vals.iter().sum::<f64>() / nf;
    let sd_s = if n > 1 { (vals.iter().map(|v| (v - mean_s).powi(2)).sum::<f64>() / (n - 1) as f64).sqrt() } else { 0.0 };
    let se_s = sd_s / nf.sqrt();
    let t_crit = t_critical_95(n.saturating_sub(1));
    let hw = t_crit * se_s;
    vals.sort_by(|a, b| a.total_cmp(b));
    let median_s = if n % 2 == 1 { vals[n / 2] } else { 0.5 * (vals[n / 2 - 1] + vals[n / 2]) };
    let avg = |f: fn(&W8Trial) -> f64| trials.iter().map(f).sum::<f64>() / nf;
    Ok(W8ModeStats {
        mode: mode.into(), trials_n: n, t_critical_95: t_crit, mean_s, sd_s, se_s,
        ci95_half_width_s: hw, ci95_lower_s: (mean_s - hw).max(0.0), ci95_upper_s: mean_s + hw,
        min_s: vals[0], median_s, max_s: vals[n - 1],
        mean_fe_ms: avg(|t| t.fe_ms), mean_hir_ms: avg(|t| t.hir_ms),
        mean_backend_ms: avg(|t| t.backend_ms), mean_link_ms: avg(|t| t.link_ms),
        budget_s, passed: mean_s + hw < budget_s,
    })
}

pub fn discover_vuro_bin(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return p.is_file().then(|| p.to_path_buf()).ok_or_else(|| format!("missing --vuro-bin {}", p.display()));
    }
    if let Ok(v) = env::var("VURO_BIN") {
        let p = PathBuf::from(v.trim());
        if p.is_file() { return Ok(p); }
    }
    let mut cands = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../platform/mlir_backend/target/release/vuro")];
    if let Ok(h) = env::var("HOME") { cands.push(PathBuf::from(h).join("vuro-work/platform/mlir_backend/target/release/vuro")); }
    cands.into_iter().find(|p| p.is_file())
        .ok_or_else(|| "could not locate release `vuro` binary (pass --vuro-bin)".into())
}

pub fn run_w8_benchmark(cfg: &W8BenchConfig) -> Result<W8Receipt, String> {
    if cfg.trials < 2 { return Err("W8 statistical receipt requires >= 2 trials (default N=7)".into()); }
    let vuro_bin = discover_vuro_bin(cfg.vuro_bin.as_deref())?;
    let threads = cfg.threads.unwrap_or_else(|| vuro_pal::sync::cpu_count().max(1));

    let mut dev_trials = Vec::with_capacity(cfg.trials);
    for i in 1..=cfg.trials { dev_trials.push(run_trial(&vuro_bin, false, cfg.modules, cfg.target_loc, threads, i)?); }
    let mut release_trials = Vec::with_capacity(cfg.trials);
    for i in 1..=cfg.trials { release_trials.push(run_trial(&vuro_bin, true, cfg.modules, cfg.target_loc, threads, i)?); }

    let dev_stats = compute_mode_stats("dev", &dev_trials, cfg.dev_budget_s)?;
    let release_stats = compute_mode_stats("release", &release_trials, cfg.release_budget_s)?;
    let first = &dev_trials[0];
    if first.loc < W8_MIN_LOC { return Err(format!("W8 LOC {} < {W8_MIN_LOC}", first.loc)); }

    let receipt = W8Receipt {
        schema_version: "vuro-w8-cross-receipt/v1".into(),
        host: first_line("hostname", &[]).unwrap_or_else(|| "sansha-249".into()),
        host_triple: TargetConfig::host_triple().into(),
        cpu_threads: threads,
        llvm_version: first_line("/usr/lib/llvm-20/bin/clang", &["--version"])
            .or_else(|| first_line("clang-20", &["--version"])).unwrap_or_else(|| "llvm-20".into()),
        rustc_version: first_line("rustc", &["--version"]).unwrap_or_else(|| "rustc".into()),
        modules: first.modules, loc: first.loc, fns: first.fns, trials_n: cfg.trials,
        overall_passed: dev_stats.passed && release_stats.passed && first.loc >= W8_MIN_LOC,
        dev_trials, release_trials, dev_stats, release_stats,
    };
    receipt.write_json(&cfg.out_path)?;

    if !receipt.dev_stats.passed {
        return Err(format!("W8 Dev CI95 upper {:.4}s >= {:.2}s", receipt.dev_stats.ci95_upper_s, cfg.dev_budget_s));
    }
    if !receipt.release_stats.passed {
        return Err(format!("W8 Release CI95 upper {:.4}s >= {:.2}s", receipt.release_stats.ci95_upper_s, cfg.release_budget_s));
    }
    Ok(receipt)
}

fn run_trial(vuro: &Path, rel: bool, modules: usize, loc: usize, threads: usize, idx: usize) -> Result<W8Trial, String> {
    let out = Command::new(vuro)
        .args(["bench-w8", if rel { "--release" } else { "--dev" }, "--modules", &modules.to_string(), "--loc", &loc.to_string(), "--threads", &threads.to_string()])
        .output().map_err(|e| format!("spawn {}: {e}", vuro.display()))?;
    if !out.status.success() {
        return Err(format!("vuro bench-w8 trial #{idx} (rel={rel}) failed:\n{}", String::from_utf8_lossy(&out.stderr)));
    }
    parse_w8_stdout(&String::from_utf8_lossy(&out.stdout), idx)
}

fn first_line(bin: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(bin).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).lines().next().map(|s| s.trim().to_string()))?
}

impl W8Receipt {
    pub fn to_json(&self) -> String {
        let mut o = String::with_capacity(4096);
        let _ = writeln!(o, "{{\n  \"schema_version\": \"{}\",\n  \"host\": \"{}\",\n  \"host_triple\": \"{}\",", json_escape(&self.schema_version), json_escape(&self.host), json_escape(&self.host_triple));
        let _ = writeln!(o, "  \"cpu_threads\": {},\n  \"llvm_version\": \"{}\",\n  \"rustc_version\": \"{}\",", self.cpu_threads, json_escape(&self.llvm_version), json_escape(&self.rustc_version));
        let _ = writeln!(o, "  \"modules\": {},\n  \"loc\": {},\n  \"fns\": {},\n  \"trials_n\": {},\n  \"overall_passed\": {},", self.modules, self.loc, self.fns, self.trials_n, self.overall_passed);
        write_stats(&mut o, "dev_stats", &self.dev_stats, true);
        write_stats(&mut o, "release_stats", &self.release_stats, true);
        write_trials(&mut o, "dev_trials", &self.dev_trials, true);
        write_trials(&mut o, "release_trials", &self.release_trials, false);
        o.push_str("}\n");
        o
    }
    pub fn write_json(&self, path: &Path) -> Result<(), String> { atomic_write_file(path, self.to_json().as_bytes()) }
}

fn write_stats(o: &mut String, k: &str, s: &W8ModeStats, comma: bool) {
    let _ = writeln!(o, "  \"{k}\": {{");
    let _ = writeln!(o, "    \"mode\": \"{}\",\n    \"trials_n\": {},\n    \"t_critical_95\": {:.6},", json_escape(&s.mode), s.trials_n, s.t_critical_95);
    let _ = writeln!(o, "    \"mean_s\": {:.6},\n    \"sd_s\": {:.6},\n    \"se_s\": {:.6},", s.mean_s, s.sd_s, s.se_s);
    let _ = writeln!(o, "    \"ci95_half_width_s\": {:.6},\n    \"ci95_lower_s\": {:.6},\n    \"ci95_upper_s\": {:.6},", s.ci95_half_width_s, s.ci95_lower_s, s.ci95_upper_s);
    let _ = writeln!(o, "    \"min_s\": {:.6},\n    \"median_s\": {:.6},\n    \"max_s\": {:.6},", s.min_s, s.median_s, s.max_s);
    let _ = writeln!(o, "    \"mean_fe_ms\": {:.3},\n    \"mean_hir_ms\": {:.3},\n    \"mean_backend_ms\": {:.3},\n    \"mean_link_ms\": {:.3},", s.mean_fe_ms, s.mean_hir_ms, s.mean_backend_ms, s.mean_link_ms);
    let _ = writeln!(o, "    \"budget_s\": {:.3},\n    \"passed\": {}\n  }}{}", s.budget_s, s.passed, if comma { "," } else { "" });
}

fn write_trials(o: &mut String, k: &str, trials: &[W8Trial], comma: bool) {
    let _ = writeln!(o, "  \"{k}\": [");
    for (i, t) in trials.iter().enumerate() {
        let _ = writeln!(
            o,
            "    {{\"trial\": {}, \"loc\": {}, \"fns\": {}, \"shards\": {}, \"threads\": {}, \"fe_ms\": {:.2}, \"hir_ms\": {:.2}, \"backend_ms\": {:.2}, \"link_ms\": {:.2}, \"total_ms\": {:.2}, \"total_s\": {:.4}}}{}",
            t.trial_index, t.loc, t.fns, t.shards, t.threads, t.fe_ms, t.hir_ms, t.backend_ms, t.link_ms, t.total_ms, t.total_s,
            if i + 1 < trials.len() { "," } else { "" }
        );
    }
    let _ = writeln!(o, "  ]{}", if comma { "," } else { "" });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_w8_stdout_and_computes_exact_n7_ci95() {
        let line = "[W8 dev] modules=100 loc=100828 fns=5800 shards=32 threads=32 mlir_kb=41342 bin_kb=11939 fe_ms=27.76 hir_ms=28.01 backend_ms=658.53 link_ms=34.36 total_ms=749.12 total_s=0.749\n";
        let t0 = parse_w8_stdout(line, 1).unwrap();
        assert_eq!((t0.mode.as_str(), t0.modules, t0.loc, t0.fns), ("dev", 100, 100828, 5800));
        let times = [740.0, 750.0, 745.0, 755.0, 748.0, 752.0, 744.0];
        let trials: Vec<W8Trial> = times.iter().enumerate().map(|(i, &ms)| W8Trial {
            trial_index: i + 1, total_ms: ms, total_s: ms / 1000.0, ..t0.clone()
        }).collect();
        let st = compute_mode_stats("dev", &trials, W8_DEV_BUDGET_S).unwrap();
        assert_eq!(st.trials_n, 7);
        assert!((st.t_critical_95 - 2.446_911_85).abs() < 1e-6);
        assert!((st.mean_s - 0.747_714_285).abs() < 1e-5 && st.ci95_upper_s < W8_DEV_BUDGET_S && st.passed);
        assert!(!compute_mode_stats("dev", &trials, 0.74).unwrap().passed);
    }
}
