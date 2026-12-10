//! Compiled Lean 4 oracle (`vuro_model_oracle --step-stdin`) IPC driver,
//! coverage obligation ledger, and deterministic SplitMix64 PRNG.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::json_mini::{parse_json, JsonVal};

/// Deterministic SplitMix64 PRNG for reproducible seeded MBT traces.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self { Self { state: seed } }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn range(&mut self, bound: usize) -> usize {
        if bound <= 1 { 0 } else { (self.next_u64() as usize) % bound }
    }

    #[inline]
    pub fn gen_bool(&mut self) -> bool { (self.next_u64() & 1) == 1 }
}

#[derive(Debug, Clone)]
pub struct ObligationEntry {
    pub id: String,
    pub machine: String,
    pub state_class: String,
    pub event_class: String,
    pub guard_outcome: String,
    pub reachable: bool,
    pub proof_ref: String,
    pub hit_count: u64,
}

#[derive(Debug, Clone)]
pub struct CoverageTracker {
    pub entries: BTreeMap<String, ObligationEntry>,
    pub total_transitions: u64,
    pub transitions_per_machine: BTreeMap<String, u64>,
    pub unknown_cells: Vec<String>,
}

impl CoverageTracker {
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let doc = parse_json(&raw)?;
        let obs = doc.get("obligations").and_then(JsonVal::as_arr)
            .ok_or_else(|| "missing obligations array".to_string())?;
        let mut entries = BTreeMap::new();
        for o in obs {
            let id = o.get_str("id").ok_or("missing id")?.to_string();
            let entry = ObligationEntry {
                id: id.clone(),
                machine: o.get_str("machine").ok_or("missing machine")?.to_string(),
                state_class: o.get_str("state_class").ok_or("missing state_class")?.to_string(),
                event_class: o.get_str("event_class").ok_or("missing event_class")?.to_string(),
                guard_outcome: o.get_str("guard_outcome").ok_or("missing guard_outcome")?.to_string(),
                reachable: o.get_bool("reachable").ok_or("missing reachable")?,
                proof_ref: o.get_str("proof_ref").ok_or("missing proof_ref")?.to_string(),
                hit_count: 0,
            };
            entries.insert(id, entry);
        }
        Ok(Self {
            entries,
            total_transitions: 0,
            transitions_per_machine: BTreeMap::new(),
            unknown_cells: Vec::new(),
        })
    }

    pub fn record(&mut self, machine: &str, cell_id: &str) {
        if cell_id == "RESET" {
            return;
        }
        self.total_transitions += 1;
        *self.transitions_per_machine.entry(machine.to_string()).or_insert(0) += 1;
        if let Some(e) = self.entries.get_mut(cell_id) {
            e.hit_count += 1;
        } else {
            self.unknown_cells.push(format!("{machine}:{cell_id}"));
        }
    }

    pub fn reachable_totals(&self) -> (usize, usize) {
        let total = self.entries.values().filter(|e| e.reachable).count();
        let hit = self.entries.values().filter(|e| e.reachable && e.hit_count > 0).count();
        (hit, total)
    }

    pub fn unreachable_totals(&self) -> (usize, usize) {
        let total = self.entries.values().filter(|e| !e.reachable).count();
        let hit = self.entries.values().filter(|e| !e.reachable && e.hit_count > 0).count();
        (hit, total)
    }

    pub fn missing_reachable_ids(&self) -> Vec<String> {
        self.entries.values()
            .filter(|e| e.reachable && e.hit_count == 0)
            .map(|e| format!("{} ({} [{}] {} -> {} via {})", e.id, e.machine, e.state_class, e.event_class, e.guard_outcome, e.proof_ref))
            .collect()
    }

    pub fn triggered_unreachable_ids(&self) -> Vec<String> {
        self.entries.values()
            .filter(|e| !e.reachable && e.hit_count > 0)
            .map(|e| format!("{} ({} hits={})", e.id, e.machine, e.hit_count))
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct OracleResponse {
    pub outcome: String,
    pub state_class: String,
    pub state: JsonVal,
}

/// Persistent child process wrapping `formal/.lake/build/bin/vuro_model_oracle --step-stdin`.
pub struct OracleClient {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    line_buf: String,
}

impl OracleClient {
    pub fn ensure_built(repo_root: &Path) -> Result<PathBuf, String> {
        let bin = repo_root.join("formal/.lake/build/bin/vuro_model_oracle");
        if bin.is_file() {
            return Ok(bin);
        }
        let formal_dir = repo_root.join("formal");
        let home = std::env::var("HOME").unwrap_or_default();
        let path_env = format!("{home}/.elan/bin:{}", std::env::var("PATH").unwrap_or_default());
        let status = Command::new("lake")
            .args(["build", "vuro_model_oracle"])
            .current_dir(&formal_dir)
            .env("PATH", path_env)
            .status()
            .map_err(|e| format!("failed to spawn `lake build vuro_model_oracle`: {e}"))?;
        if !status.success() {
            return Err(format!("`lake build vuro_model_oracle` exited with {status}"));
        }
        if !bin.is_file() {
            return Err(format!("oracle binary still missing at {}", bin.display()));
        }
        Ok(bin)
    }

    pub fn spawn(bin: &Path) -> Result<Self, String> {
        let mut child = Command::new(bin)
            .arg("--step-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
        let stdin = BufWriter::new(child.stdin.take().ok_or("missing child stdin")?);
        let stdout = BufReader::new(child.stdout.take().ok_or("missing child stdout")?);
        Ok(Self { child, stdin, stdout, line_buf: String::with_capacity(512) })
    }

    pub fn step_raw(&mut self, json_line: &str, cov: Option<&mut CoverageTracker>) -> Result<OracleResponse, String> {
        self.stdin.write_all(json_line.as_bytes()).map_err(|e| format!("oracle write err: {e}"))?;
        self.stdin.write_all(b"\n").map_err(|e| format!("oracle nl err: {e}"))?;
        self.stdin.flush().map_err(|e| format!("oracle flush err: {e}"))?;

        self.line_buf.clear();
        let n = self.stdout.read_line(&mut self.line_buf).map_err(|e| format!("oracle read err: {e}"))?;
        if n == 0 {
            return Err(format!("oracle EOF on request: {json_line}"));
        }
        let v = parse_json(self.line_buf.trim())
            .map_err(|e| format!("oracle invalid JSON `{}`: {e}", self.line_buf.trim()))?;
        if v.get_bool("ok") != Some(true) {
            return Err(format!("oracle error on `{json_line}`: {}", self.line_buf.trim()));
        }
        let machine = v.get_str("machine").ok_or("missing machine")?;
        let _op = v.get_str("op").ok_or("missing op")?;
        let outcome = v.get_str("outcome").ok_or("missing outcome")?.to_string();
        let state_class = v.get_str("state_class").ok_or("missing state_class")?.to_string();
        let cell_id = v.get_str("cell_id").ok_or("missing cell_id")?;
        let state = v.get("state").cloned().unwrap_or(JsonVal::Null);
        if let Some(tracker) = cov {
            tracker.record(machine, cell_id);
        }
        Ok(OracleResponse { outcome, state_class, state })
    }
}

impl Drop for OracleClient {
    fn drop(&mut self) {
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
