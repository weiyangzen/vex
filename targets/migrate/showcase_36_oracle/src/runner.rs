// SPDX-License-Identifier: Apache-2.0
//! Unified `ABBA / BAAB` paired differential benchmark and parity runner.
//! Reuses one persistent Node.js V8 worker over stdin/stdout pipes so compiled Vuro (`A`)
//! and live V8 (`B`) slots interleave chronologically without per-slot spawn overhead.

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write as _};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use vuro_hybrid_partitioner::{
    emit_artifacts, partition_modules, CompatTier, ModuleInput, PartitionConfig,
    TierCBoundaryPolicy, DEFAULT_SIGNING_SEED,
};
use vuro_pkg_vrb::{decode_and_verify_vrb2, ed25519_public_key, TargetIsa};
use vuro_ts_frontend_v2::ast::SourceMode;
use vuro_ts_frontend_v2::parse_source;
use vuro_web_abi_v1::compile_standard_corpus;
use crate::cases::{ALL_DOMAINS, JS_PRELUDE, SHOWCASE_CASES};
use crate::test262_oracle::{run_test262_oracle, Test262Report};
use crate::{decode_hex_utf8, fnv1a_bytes, json_quote, METHODOLOGY_NOTE, ORACLE_TAG};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotActor { Vuro, V8 }

#[derive(Debug, Clone)]
pub struct OracleConfig { pub rounds: usize, pub node_bin: String, pub inject_divergence: bool }
impl Default for OracleConfig {
    fn default() -> Self { Self { rounds: 4, node_bin: "node".into(), inject_divergence: false } }
}

#[derive(Debug, Clone)]
pub struct AdaptedCaseMeta {
    pub id: &'static str, pub partition_tier: &'static str, pub vrb2_target_isa: &'static str,
    pub vrb2_bytes: usize, pub vrb2_sri_sha384: String, pub vrb2_verified: bool,
}

#[derive(Debug, Clone)]
pub struct CaseReport {
    pub id: &'static str, pub domain: &'static str, pub name: &'static str, pub iters: u32,
    pub schedule: &'static str, pub partition_tier: &'static str, pub vrb2_target_isa: &'static str,
    pub vrb2_bytes: usize, pub vrb2_sri_sha384: String, pub vrb2_verified: bool,
    pub sample_output: String, pub batch_fnv32: String, pub v8_samples_ns: Vec<u64>,
    pub vuro_samples_ns: Vec<u64>, pub v8_median_ns: f64, pub vuro_median_ns: f64,
    pub speedup_ratio: f64, pub matched: bool,
}

#[derive(Debug, Clone)]
pub struct DomainSummary {
    pub domain: &'static str, pub total: usize, pub matched: usize, pub divergences: usize, pub geomean_speedup: f64,
}

#[derive(Debug, Clone)]
pub struct OracleReport {
    pub engine: &'static str, pub methodology_note: &'static str, pub node_version: String,
    pub rounds: usize, pub schedule_policy: &'static str, pub webabi_domains: usize,
    pub webabi_opcodes: usize, pub webabi_sha256: String, pub vrb2_verified_count: usize,
    pub showcase_total: usize, pub showcase_matched: usize, pub showcase_divergences: usize,
    pub geomean_speedup: f64, pub median_speedup: f64, pub min_speedup: f64, pub max_speedup: f64,
    pub domains: Vec<DomainSummary>, pub cases: Vec<CaseReport>, pub test262: Test262Report,
}

#[derive(Debug, Clone)]
pub struct SelftestSummary {
    pub node_version: String, pub webabi_domains: usize, pub webabi_opcodes: usize,
    pub showcase_matched: usize, pub showcase_divergences: usize, pub vrb2_verified: usize,
    pub test262_matched: usize, pub test262_divergences: usize, pub geomean_speedup: f64,
    pub divergence_guard_ok: bool,
}

impl SelftestSummary {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"status\":\"ok\",\"engine\":{},\"node_version\":{},\"webabi_domains\":{},\"webabi_opcodes\":{},\"showcase_matched\":{},\"showcase_divergences\":{},\"vrb2_verified\":{},\"test262_scope\":{},\"test262_matched\":{},\"test262_divergences\":{},\"geomean_speedup\":{:.6},\"divergence_guard_ok\":{}}}",
            json_quote(ORACLE_TAG), json_quote(&self.node_version), self.webabi_domains, self.webabi_opcodes,
            self.showcase_matched, self.showcase_divergences, self.vrb2_verified, json_quote(crate::TEST262_SCOPE),
            self.test262_matched, self.test262_divergences, self.geomean_speedup, self.divergence_guard_ok,
        )
    }
}

pub const fn schedule_for_index(idx: usize) -> (&'static str, [SlotActor; 4]) {
    if (idx & 1) == 0 { ("ABBA", [SlotActor::Vuro, SlotActor::V8, SlotActor::V8, SlotActor::Vuro]) }
    else { ("BAAB", [SlotActor::V8, SlotActor::Vuro, SlotActor::Vuro, SlotActor::V8]) }
}

pub fn compute_median(samples: &[u64]) -> f64 {
    if samples.is_empty() { return 0.0; }
    let mut s = samples.to_vec();
    s.sort_unstable();
    let m = s.len() / 2;
    if s.len() % 2 == 1 { s[m] as f64 } else { (s[m - 1] as f64 + s[m] as f64) / 2.0 }
}

pub fn compute_median_f64(values: &[f64]) -> f64 {
    if values.is_empty() { return 0.0; }
    let mut s = values.to_vec();
    s.sort_by(f64::total_cmp);
    let m = s.len() / 2;
    if s.len() % 2 == 1 { s[m] } else { (s[m - 1] + s[m]) / 2.0 }
}

pub fn compute_geomean(ratios: &[f64]) -> Result<f64, String> {
    if ratios.is_empty() { return Err("empty ratio slice".into()); }
    let mut sum = 0.0f64;
    for &r in ratios {
        if !r.is_finite() || r <= 0.0 { return Err(format!("invalid ratio: {r}")); }
        sum += r.ln();
    }
    Ok((sum / ratios.len() as f64).exp())
}

pub fn verify_parity(id: &str, vh: &str, jh: &str, vs: &str, js: &str) -> Result<(), String> {
    if vh != jh || vs != js {
        return Err(format!("parity divergence in `{id}`: vuro=({vh}, `{vs}`) != v8=({jh}, `{js}`)"));
    }
    Ok(())
}

pub fn corrupt_digest(digest: &str) -> String {
    let mut b = digest.as_bytes().to_vec();
    match b.first_mut() { Some(c) => *c = if *c == b'0' { b'1' } else { b'0' }, None => b.push(b'x') }
    String::from_utf8(b).unwrap_or_else(|_| "corrupted".into())
}

fn tier_label(t: CompatTier) -> &'static str {
    match t { CompatTier::TierAPure => "tier_a_pure", CompatTier::TierBWebAbi => "tier_b_webabi", CompatTier::TierCDynamic => "tier_c_dynamic" }
}

/// Parses, partitions via `vuro-hybrid-partitioner`, packs `VRB2` `wasm32_mvp_simd`,
/// and Ed25519-verifies all 36 showcase TypeScript sources.
pub fn adapt_all_showcase_cases() -> Result<Vec<AdaptedCaseMeta>, String> {
    let pubkey = ed25519_public_key(&DEFAULT_SIGNING_SEED);
    let mut out = Vec::with_capacity(SHOWCASE_CASES.len());
    for c in &SHOWCASE_CASES {
        let parsed = parse_source(c.ts_source, SourceMode::Ts);
        if !parsed.diagnostics.is_empty() { return Err(format!("TS parse `{}`: {}", c.id, parsed.diagnostics[0].message)); }
        let pcfg = PartitionConfig {
            module_name: format!("showcase-{}", c.id.replace('_', "-")),
            call_tier_c_policy: TierCBoundaryPolicy::PromoteCallerToTierC,
            signing_seed: DEFAULT_SIGNING_SEED,
        };
        let input = ModuleInput { rel_path: format!("src/{}.ts", c.id), source: c.ts_source.into() };
        let plan = partition_modules(&[input], &pcfg).map_err(|e| format!("partition `{}`: {e}", c.id))?;
        let primary_tier = plan.symbols.first().map(|s| tier_label(s.tier)).ok_or_else(|| format!("no symbols in `{}`", c.id))?;
        let emitted = emit_artifacts(&plan, &pcfg).map_err(|e| format!("emit VRB2 `{}`: {e}", c.id))?;
        let verified = decode_and_verify_vrb2(&emitted.adapted_vrb, Some(&pubkey)).map_err(|e| format!("verify VRB2 `{}`: {e}", c.id))?;
        if verified.header.target_isa != TargetIsa::Wasm32MvpSimd { return Err(format!("bad ISA in `{}`", c.id)); }
        let sri = verified.header.sri_string();
        if sri != emitted.vrb2_sri_sha384 || !sri.starts_with("sha384-") { return Err(format!("SRI mismatch in `{}`", c.id)); }
        out.push(AdaptedCaseMeta { id: c.id, partition_tier: primary_tier, vrb2_target_isa: "wasm32_mvp_simd", vrb2_bytes: emitted.adapted_vrb.len(), vrb2_sri_sha384: sri, vrb2_verified: true });
    }
    Ok(out)
}

pub fn query_node_version(node_bin: &str) -> Result<String, String> {
    let out = Command::new(node_bin).arg("-v").output().map_err(|e| format!("invoke `{node_bin} -v`: {e}"))?;
    if !out.status.success() { return Err(format!("`{node_bin} -v` exited {}", out.status)); }
    let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
    ver.starts_with('v').then_some(ver).ok_or_else(|| "unexpected node -v output".into())
}

struct NodeWorker { child: Child, stdin: Option<ChildStdin>, stdout: BufReader<ChildStdout>, temp_dir: PathBuf }

impl NodeWorker {
    fn spawn(node_bin: &str) -> Result<Self, String> {
        let (base, pid) = (std::env::temp_dir(), std::process::id());
        let temp_dir = loop {
            let dir = base.join(format!("vuro-mig008-{pid}-{}", TEMP_SEQ.fetch_add(1, Ordering::Relaxed)));
            match fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("temp dir: {e}")),
            }
        };
        let mut script = format!("\"use strict\";\nconst fs = require(\"node:fs\"), rl = require(\"node:readline\");\n{JS_PRELUDE}\nconst CASES = [\n");
        for c in &SHOWCASE_CASES { let _ = writeln!(script, "  {},", c.js_fn); }
        script.push_str(
            "];\nconst iface = rl.createInterface({ input: process.stdin, crlfDelay: Infinity });\n\
             iface.on(\"line\", (line) => {\n\
               if (line === \"QUIT\") { iface.close(); process.exit(0); }\n\
               const [, iS, nS] = line.split(\" \"); const fn = CASES[Number(iS)], n = Number(nS);\n\
               let h = 0x811c9dc5, first = \"\"; const t0 = process.hrtime.bigint();\n\
               for (let i = 0; i < n; i++) { const o = fn(i); if (i === 0) first = o; h = fnvStr(h, o); }\n\
               fs.writeSync(1, `${process.hrtime.bigint() - t0} ${hex8(h)} ${Buffer.from(first, \"utf8\").toString(\"hex\")}\\n`);\n\
             });\n",
        );
        let script_path = temp_dir.join("worker.cjs");
        if let Err(e) = fs::write(&script_path, script) { let _ = fs::remove_dir_all(&temp_dir); return Err(e.to_string()); }
        let mut child = Command::new(node_bin).arg(&script_path).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
            .spawn().map_err(|e| { let _ = fs::remove_dir_all(&temp_dir); format!("spawn `{node_bin}`: {e}") })?;
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().ok_or("missing worker stdout")?);
        Ok(Self { child, stdin, stdout, temp_dir })
    }

    fn run_slot(&mut self, idx: usize, iters: u32) -> Result<(u64, String, String), String> {
        let stdin = self.stdin.as_mut().ok_or("worker stdin closed")?;
        writeln!(stdin, "RUN {idx} {iters}").and_then(|_| stdin.flush()).map_err(|e| e.to_string())?;
        let mut line = String::new();
        if self.stdout.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err(format!("Node worker exited early at case {idx}"));
        }
        let mut p = line.trim().splitn(3, ' ');
        let ns = p.next().ok_or("missing ns")?.parse::<u64>().map_err(|e| e.to_string())?;
        let hash = p.next().ok_or("missing hash")?.to_string();
        let sample = decode_hex_utf8(p.next().ok_or("missing sample hex")?)?;
        Ok((ns, hash, sample))
    }

    fn shutdown(mut self) -> Result<(), String> {
        if let Some(mut s) = self.stdin.take() { let _ = writeln!(s, "QUIT"); let _ = s.flush(); }
        let st = self.child.wait().map_err(|e| e.to_string())?;
        st.success().then_some(()).ok_or_else(|| format!("Node worker exited {st}"))
    }
}

impl Drop for NodeWorker {
    fn drop(&mut self) { self.stdin.take(); let _ = self.child.kill(); let _ = self.child.wait(); let _ = fs::remove_dir_all(&self.temp_dir); }
}

fn run_vuro_slot(kernel: fn(u32) -> String, iters: u32) -> (u64, String, String) {
    let (mut h, mut first, t0) = (0x811c_9dc5u32, String::new(), Instant::now());
    for i in 0..iters {
        let out = black_box(kernel(black_box(i)));
        h = fnv1a_bytes(h, out.as_bytes());
        if i == 0 { first = out; }
    }
    (t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64, format!("{h:08x}"), first)
}

fn record_slot(id: &str, slot: &mut Option<(String, String)>, h: String, sample: String) -> Result<(), String> {
    if let Some((ref ph, ref ps)) = slot { verify_parity(id, ph, &h, ps, &sample) } else { *slot = Some((h, sample)); Ok(()) }
}

/// Runs full adaptation, live `ABBA/BAAB` paired timing & parity, and live Test262 static-subset check.
pub fn run_oracle(cfg: &OracleConfig) -> Result<OracleReport, String> {
    if cfg.rounds == 0 || cfg.rounds > 64 { return Err(format!("rounds must be in 1..=64, got {}", cfg.rounds)); }
    let node_version = query_node_version(&cfg.node_bin)?;
    let webabi = compile_standard_corpus().map_err(|d| format!("WebABI compile failed: {} diags", d.len()))?;
    let adapted = adapt_all_showcase_cases()?;
    let mut worker = NodeWorker::spawn(&cfg.node_bin)?;
    for (idx, c) in SHOWCASE_CASES.iter().enumerate() {
        let _ = run_vuro_slot(c.kernel, c.iters);
        let _ = worker.run_slot(idx, c.iters)?;
    }
    let n = SHOWCASE_CASES.len();
    let (mut vuro_s, mut v8_s) = (vec![Vec::with_capacity(cfg.rounds * 2); n], vec![Vec::with_capacity(cfg.rounds * 2); n]);
    let (mut ref_h, mut ref_out) = (vec![String::new(); n], vec![String::new(); n]);
    for round in 0..cfg.rounds {
        for (idx, c) in SHOWCASE_CASES.iter().enumerate() {
            let (_, slots) = schedule_for_index(idx);
            let (mut vp, mut jp) = (None, None);
            for actor in slots {
                match actor {
                    SlotActor::Vuro => {
                        let (ns, h, s) = run_vuro_slot(c.kernel, c.iters);
                        vuro_s[idx].push(ns);
                        record_slot(c.id, &mut vp, h, s)?;
                    }
                    SlotActor::V8 => {
                        let (ns, mut h, s) = worker.run_slot(idx, c.iters)?;
                        v8_s[idx].push(ns);
                        if cfg.inject_divergence && round == 0 && idx == 0 { h = corrupt_digest(&h); }
                        record_slot(c.id, &mut jp, h, s)?;
                    }
                }
            }
            let ((vh, vs), (jh, js)) = (vp.unwrap(), jp.unwrap());
            verify_parity(c.id, &vh, &jh, &vs, &js)?;
            if round == 0 { ref_h[idx] = vh; ref_out[idx] = vs; } else { verify_parity(c.id, &ref_h[idx], &vh, &ref_out[idx], &vs)?; }
        }
    }
    worker.shutdown()?;

    let mut cases = Vec::with_capacity(n);
    let mut ratios = Vec::with_capacity(n);
    for (idx, (c, meta)) in SHOWCASE_CASES.iter().zip(adapted).enumerate() {
        let (sched, _) = schedule_for_index(idx);
        let (v8_med, vuro_med) = (compute_median(&v8_s[idx]), compute_median(&vuro_s[idx]));
        let ratio = v8_med / vuro_med.max(1.0);
        ratios.push(ratio);
        cases.push(CaseReport {
            id: c.id, domain: c.domain.as_str(), name: c.name, iters: c.iters, schedule: sched,
            partition_tier: meta.partition_tier, vrb2_target_isa: meta.vrb2_target_isa,
            vrb2_bytes: meta.vrb2_bytes, vrb2_sri_sha384: meta.vrb2_sri_sha384, vrb2_verified: meta.vrb2_verified,
            sample_output: ref_out[idx].clone(), batch_fnv32: ref_h[idx].clone(),
            v8_samples_ns: v8_s[idx].clone(), vuro_samples_ns: vuro_s[idx].clone(),
            v8_median_ns: v8_med, vuro_median_ns: vuro_med, speedup_ratio: ratio, matched: true,
        });
    }
    let domains: Vec<DomainSummary> = ALL_DOMAINS.iter().map(|d| {
        let label = d.as_str();
        let dr: Vec<f64> = cases.iter().filter(|c| c.domain == label).map(|c| c.speedup_ratio).collect();
        Ok(DomainSummary { domain: label, total: dr.len(), matched: dr.len(), divergences: 0, geomean_speedup: compute_geomean(&dr)? })
    }).collect::<Result<_, String>>()?;

    let test262 = run_test262_oracle(&cfg.node_bin)?;
    if test262.divergences > 0 {
        let f = test262.outcomes.iter().find(|o| !o.matched).unwrap();
        return Err(format!("Test262 divergence ({}/{}): `{}` vuro=`{}` node=`{}`", test262.divergences, test262.total, f.id, f.vuro_output, f.node_output));
    }
    Ok(OracleReport {
        engine: ORACLE_TAG, methodology_note: METHODOLOGY_NOTE, node_version, rounds: cfg.rounds,
        schedule_policy: "even:ABBA,odd:BAAB", webabi_domains: webabi.domains.len(),
        webabi_opcodes: webabi.opcodes.len(), webabi_sha256: webabi.abi_sha256,
        vrb2_verified_count: cases.iter().filter(|c| c.vrb2_verified).count(),
        showcase_total: cases.len(), showcase_matched: cases.len(), showcase_divergences: 0,
        geomean_speedup: compute_geomean(&ratios)?, median_speedup: compute_median_f64(&ratios),
        min_speedup: ratios.iter().copied().reduce(f64::min).unwrap_or(0.0),
        max_speedup: ratios.iter().copied().reduce(f64::max).unwrap_or(0.0),
        domains, cases, test262,
    })
}

pub fn run_selftest(node_bin: &str) -> Result<SelftestSummary, String> {
    let rep = run_oracle(&OracleConfig { rounds: 2, node_bin: node_bin.into(), inject_divergence: false })?;
    let guard = run_oracle(&OracleConfig { rounds: 1, node_bin: node_bin.into(), inject_divergence: true });
    let ok = matches!(guard, Err(ref m) if m.contains("parity divergence"));
    if !ok { return Err("divergence guard failed to reject mutated digest".into()); }
    Ok(SelftestSummary {
        node_version: rep.node_version, webabi_domains: rep.webabi_domains, webabi_opcodes: rep.webabi_opcodes,
        showcase_matched: rep.showcase_matched, showcase_divergences: rep.showcase_divergences,
        vrb2_verified: rep.vrb2_verified_count, test262_matched: rep.test262.matched,
        test262_divergences: rep.test262.divergences, geomean_speedup: rep.geomean_speedup, divergence_guard_ok: ok,
    })
}

fn fmt_u64s(vals: &[u64]) -> String { format!("[{}]", vals.iter().map(u64::to_string).collect::<Vec<_>>().join(",")) }

impl OracleReport {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(28 * 1024);
        let _ = write!(out, "{{\n  \"engine\": {},\n  \"methodology_note\": {},\n  \"node_version\": {},\n  \"rounds\": {},\n  \"schedule_policy\": {},\n  \"webabi_domains\": {},\n  \"webabi_opcodes\": {},\n  \"webabi_sha256\": {},\n  \"vrb2_verified_count\": {},\n  \"showcase\": {{\n    \"total\": {}, \"matched\": {}, \"divergences\": {},\n    \"geomean_speedup\": {:.6}, \"median_speedup\": {:.6}, \"min_speedup\": {:.6}, \"max_speedup\": {:.6},\n    \"domains\": [\n",
            json_quote(self.engine), json_quote(self.methodology_note), json_quote(&self.node_version),
            self.rounds, json_quote(self.schedule_policy), self.webabi_domains, self.webabi_opcodes,
            json_quote(&self.webabi_sha256), self.vrb2_verified_count, self.showcase_total,
            self.showcase_matched, self.showcase_divergences, self.geomean_speedup, self.median_speedup,
            self.min_speedup, self.max_speedup);
        for (i, d) in self.domains.iter().enumerate() {
            let sep = if i + 1 < self.domains.len() { "," } else { "" };
            let _ = writeln!(out, "      {{\"domain\":{},\"total\":{},\"matched\":{},\"divergences\":{},\"geomean_speedup\":{:.6}}}{sep}",
                json_quote(d.domain), d.total, d.matched, d.divergences, d.geomean_speedup);
        }
        out.push_str("    ],\n    \"cases\": [\n");
        for (i, c) in self.cases.iter().enumerate() {
            let sep = if i + 1 < self.cases.len() { "," } else { "" };
            let _ = writeln!(out, "      {{\"id\":{},\"domain\":{},\"name\":{},\"iters\":{},\"schedule\":{},\"partition_tier\":{},\"vrb2_target_isa\":{},\"vrb2_bytes\":{},\"vrb2_sri_sha384\":{},\"vrb2_verified\":{},\"matched\":{},\"batch_fnv32\":{},\"sample_output\":{},\"v8_median_ns\":{:.2},\"vuro_median_ns\":{:.2},\"speedup_ratio\":{:.6},\"v8_samples_ns\":{},\"vuro_samples_ns\":{}}}{sep}",
                json_quote(c.id), json_quote(c.domain), json_quote(c.name), c.iters, json_quote(c.schedule),
                json_quote(c.partition_tier), json_quote(c.vrb2_target_isa), c.vrb2_bytes, json_quote(&c.vrb2_sri_sha384),
                c.vrb2_verified, c.matched, json_quote(&c.batch_fnv32), json_quote(&c.sample_output),
                c.v8_median_ns, c.vuro_median_ns, c.speedup_ratio, fmt_u64s(&c.v8_samples_ns), fmt_u64s(&c.vuro_samples_ns));
        }
        let _ = write!(out, "    ]\n  }},\n  \"test262\": {{\n    \"scope\": {}, \"total\": {}, \"matched\": {}, \"divergences\": {},\n    \"cases\": [\n",
            json_quote(self.test262.scope), self.test262.total, self.test262.matched, self.test262.divergences);
        for (i, t) in self.test262.outcomes.iter().enumerate() {
            let sep = if i + 1 < self.test262.outcomes.len() { "," } else { "" };
            let _ = writeln!(out, "      {{\"id\":{},\"category\":{},\"matched\":{},\"vuro_output\":{},\"node_output\":{}}}{sep}",
                json_quote(t.id), json_quote(t.category), t.matched, json_quote(&t.vuro_output), json_quote(&t.node_output));
        }
        out.push_str("    ]\n  }\n}\n");
        out
    }

    pub fn summary_json(&self) -> String {
        format!(
            "{{\"status\":\"ok\",\"node_version\":{},\"rounds\":{},\"showcase_matched\":{},\"showcase_total\":{},\"showcase_divergences\":{},\"vrb2_verified_count\":{},\"geomean_speedup\":{:.6},\"median_speedup\":{:.6},\"min_speedup\":{:.6},\"max_speedup\":{:.6},\"test262_scope\":{},\"test262_matched\":{},\"test262_divergences\":{}}}",
            json_quote(&self.node_version), self.rounds, self.showcase_matched, self.showcase_total,
            self.showcase_divergences, self.vrb2_verified_count, self.geomean_speedup, self.median_speedup,
            self.min_speedup, self.max_speedup, json_quote(self.test262.scope), self.test262.matched, self.test262.divergences
        )
    }
}
