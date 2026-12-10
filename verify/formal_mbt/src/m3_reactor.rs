//! Lock-step fuzzer for Machine 3: `IoReactor` (`IoReactorModel` <-> `vuro_io_runtime::IoReactor` + `FutexQueue`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use vuro_hardening::futex_queue::{FutexOutcome, FutexQueue};
use vuro_io_runtime::{BufferLease, IoError, IoReactor, ReactorConfig, SimBackend, StaticPhase};
use vuro_pal::io_poll::IoCompletion;

use crate::json_mini::JsonVal;
use crate::oracle::{CoverageTracker, OracleClient, SplitMix64};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalSlab { Free, Leased(BufferLease), Poisoned(Option<BufferLease>) }

#[derive(Debug, Clone, Copy)]
struct LocalOp { op_id: u32, slab_idx: usize, slot_idx: u16, ud: u64 }

struct ReactorHarness {
    phase: StaticPhase,
    op_cap: usize,
    reactor: Option<IoReactor<SimBackend>>,
    slabs: Vec<LocalSlab>,
    in_flight: Vec<LocalOp>,
    op_gens: Vec<u16>,
    submitting: bool,
    futex: Arc<FutexQueue>,
    atoms: BTreeMap<u64, Arc<AtomicU32>>,
    waiters: Vec<(u64, JoinHandle<FutexOutcome>)>,
}

impl ReactorHarness {
    fn drain_waiters(&mut self) {
        for a in self.atoms.values() { self.futex.wake_all(a); }
        for (_, h) in self.waiters.drain(..) { assert_eq!(h.join().unwrap(), FutexOutcome::Woken); }
    }

    fn build_static(slabs: &mut [LocalSlab], op_cap: usize) -> Result<IoReactor<SimBackend>, String> {
        let cfg = ReactorConfig { ring_entries: op_cap.max(1) as u32, buffer_count: slabs.len().max(1), buffer_size: 64, poison_on_release: true };
        let mut r = IoReactor::with_backend(SimBackend::new(cfg.ring_entries, false), cfg).map_err(|e| format!("{e}"))?;
        if r.slab().phase() != StaticPhase::Static || r.slab().arena_slab_count() != 1 {
            return Err("IoReactor failed static freeze".into());
        }
        for s in slabs.iter_mut() {
            if matches!(s, LocalSlab::Poisoned(None)) {
                *s = LocalSlab::Poisoned(Some(r.acquire_buffer().map_err(|e| format!("{e}"))?));
            }
        }
        Ok(r)
    }

    fn reset(oracle: &mut OracleClient, cov: &mut CoverageTracker, slabs: usize, op_cap: usize) -> Result<Self, String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"reset","slabs":{slabs},"op_cap":{op_cap}}}"#), Some(cov))?;
        let h = Self {
            phase: StaticPhase::Init, op_cap, reactor: None, slabs: vec![LocalSlab::Free; slabs],
            in_flight: Vec::new(), op_gens: vec![1u16; op_cap.max(1)], submitting: false,
            futex: Arc::new(FutexQueue::with_buckets(1)), atoms: BTreeMap::new(), waiters: Vec::new(),
        };
        h.assert_parity(&resp.state)?;
        Ok(h)
    }

    fn atom_for(&mut self, addr: u64) -> Arc<AtomicU32> {
        self.atoms.entry(addr).or_insert_with(|| Arc::new(AtomicU32::new(0))).clone()
    }

    fn assert_parity(&self, st: &JsonVal) -> Result<(), String> {
        let r_phase = match self.phase { StaticPhase::Init => "init", StaticPhase::Static => "static", StaticPhase::Deinit => "deinit" };
        if st.get_str("phase") != Some(r_phase)
            || st.get_usize("slab_count") != Some(self.slabs.len())
            || st.get_usize("in_flight") != Some(self.in_flight.len())
            || st.get_bool("submitting") != Some(self.submitting)
            || st.get_usize("futex_waiters") != Some(self.waiters.len())
        {
            return Err(format!("IoReactor parity mismatch: oracle={st:?} rust_phase={r_phase}"));
        }
        if let Some(ref r) = self.reactor {
            r.check_invariants();
            if r.in_flight() != self.in_flight.len() || r.slab().arena_slab_count() != 1 {
                return Err("real IoReactor invariant drift".into());
            }
        }
        let rw: usize = self.atoms.values().map(|a| self.futex.waiter_count(a)).sum();
        if rw != self.waiters.len() { return Err(format!("FutexQueue waiters={rw} != {}", self.waiters.len())); }
        Ok(())
    }

    fn step_grow(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, count: usize) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"growSlabPool","count":{count}}}"#), Some(cov))?;
        let r_out = match self.phase {
            StaticPhase::Init => { self.slabs.extend(std::iter::repeat(LocalSlab::Free).take(count)); "okGrewSlabs" }
            StaticPhase::Static => "errHeapForbiddenStatic",
            StaticPhase::Deinit => "errBadPhase",
        };
        if r_out != resp.outcome { return Err(format!("growSlabPool: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_enter_static(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker) -> Result<(), String> {
        let resp = oracle.step_raw(r#"{"machine":"IoReactor","op":"enterStatic"}"#, Some(cov))?;
        let r_out = if self.phase == StaticPhase::Init {
            self.reactor = Some(Self::build_static(&mut self.slabs, self.op_cap)?);
            self.op_gens = vec![1u16; self.op_cap.max(1)];
            self.phase = StaticPhase::Static; self.submitting = false;
            "okEnteredStatic"
        } else { "errBadPhase" };
        if r_out != resp.outcome { return Err(format!("enterStatic: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_set_submitting(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, flag: bool) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"setSubmitting","flag":{flag}}}"#), Some(cov))?;
        let r_out = if self.phase == StaticPhase::Static { self.submitting = flag; "okSubmittingUpdated" } else { "errBadPhase" };
        if r_out != resp.outcome { return Err(format!("setSubmitting: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_submit(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, op_id: u32, slab_idx: usize) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"submitOp","op_id":{op_id},"slab_idx":{slab_idx}}}"#), Some(cov))?;
        let r_out = if self.phase != StaticPhase::Static { "errBadPhase" }
        else if self.submitting { "errReentrant" }
        else if self.in_flight.len() >= self.op_cap {
            if self.reactor.as_mut().unwrap().submit_nop(op_id as u64) != Err(IoError::OpPoolExhausted) {
                return Err("OpPool did not return OpPoolExhausted".into());
            }
            "errOpPoolFull"
        } else {
            match self.slabs.get(slab_idx).copied() {
                None => "errInvalidSlab",
                Some(LocalSlab::Leased(_)) => "errSlabBusy",
                Some(LocalSlab::Poisoned(_)) => "errSlabPoisoned",
                Some(LocalSlab::Free) => {
                    let r = self.reactor.as_mut().unwrap();
                    let lease = r.acquire_buffer().map_err(|e| format!("{e}"))?;
                    let slot_idx = r.submit_read(0, lease, 64, 0, op_id as u64).map_err(|e| format!("{e}"))?;
                    let ud = ((self.op_gens[slot_idx as usize] as u64) << 32) | (slot_idx as u64);
                    self.slabs[slab_idx] = LocalSlab::Leased(lease);
                    self.in_flight.push(LocalOp { op_id, slab_idx, slot_idx, ud });
                    "okSubmitted"
                }
            }
        };
        if r_out != resp.outcome { return Err(format!("submitOp: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_complete(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, op_id: u32, poison: bool) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"completeOp","op_id":{op_id},"poison":{poison}}}"#), Some(cov))?;
        let r_out = if self.phase != StaticPhase::Static { "errBadPhase" }
        else if let Some(pos) = self.in_flight.iter().position(|x| x.op_id == op_id) {
            let op = self.in_flight.remove(pos);
            let r = self.reactor.as_mut().unwrap();
            r.backend_mut().push_completion(IoCompletion { user_data: op.ud, result: 64, flags: 0 }).map_err(|e| format!("{e}"))?;
            let mut got = None;
            r.tick(0, 0, &mut |ev| { got = Some(ev.user_tag); }).map_err(|e| format!("{e}"))?;
            if got != Some(op_id as u64) { return Err(format!("wrong completed op: {got:?}")); }
            let ng = self.op_gens[op.slot_idx as usize].wrapping_add(1);
            self.op_gens[op.slot_idx as usize] = if ng == 0 { 1 } else { ng };
            match self.slabs[op.slab_idx] {
                LocalSlab::Poisoned(_) => "okCompletedPoisoned",
                LocalSlab::Leased(lease) if poison => { self.slabs[op.slab_idx] = LocalSlab::Poisoned(Some(lease)); "okCompletedPoisoned" }
                LocalSlab::Leased(lease) => { r.release_buffer(lease).map_err(|e| format!("{e}"))?; self.slabs[op.slab_idx] = LocalSlab::Free; "okCompleted" }
                LocalSlab::Free => return Err("in-flight op on Free slab".into()),
            }
        } else { "errOpNotFound" };
        if r_out != resp.outcome { return Err(format!("completeOp: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_poison(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, slab_idx: usize) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"poisonSlab","slab_idx":{slab_idx}}}"#), Some(cov))?;
        let r_out = if slab_idx >= self.slabs.len() { "errInvalidSlab" } else {
            match self.slabs[slab_idx] {
                LocalSlab::Poisoned(_) => {}
                LocalSlab::Leased(l) => self.slabs[slab_idx] = LocalSlab::Poisoned(Some(l)),
                LocalSlab::Free => {
                    let pin = self.reactor.as_mut().map(|r| r.acquire_buffer().map_err(|e| format!("{e}"))).transpose()?;
                    self.slabs[slab_idx] = LocalSlab::Poisoned(pin);
                }
            }
            "okPoisoned"
        };
        if r_out != resp.outcome { return Err(format!("poisonSlab: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_crash(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, quiesced: bool) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"crashRestart","quiesced":{quiesced}}}"#), Some(cov))?;
        self.drain_waiters(); self.in_flight.clear(); self.submitting = false;
        for s in &mut self.slabs {
            *s = match *s {
                LocalSlab::Free => LocalSlab::Free,
                LocalSlab::Poisoned(_) => LocalSlab::Poisoned(None),
                LocalSlab::Leased(_) => if quiesced { LocalSlab::Free } else { LocalSlab::Poisoned(None) },
            };
        }
        if self.phase == StaticPhase::Static {
            self.reactor = Some(Self::build_static(&mut self.slabs, self.op_cap)?);
            self.op_gens = vec![1u16; self.op_cap.max(1)];
        }
        if resp.outcome != "okCrashRecovered" { return Err(format!("crashRestart: {}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_deinit(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker) -> Result<(), String> {
        let resp = oracle.step_raw(r#"{"machine":"IoReactor","op":"deinit"}"#, Some(cov))?;
        self.drain_waiters(); self.reactor = None; self.in_flight.clear(); self.submitting = false; self.phase = StaticPhase::Deinit;
        if resp.outcome != "okDeinit" { return Err(format!("deinit: {}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_fwait(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, addr: u64, tid: u32, cur: u32, exp: u32) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"futexWait","addr":{addr},"tid":{tid},"cur_val":{cur},"exp_val":{exp},"deadline":5000}}"#), Some(cov))?;
        let atom = self.atom_for(addr);
        atom.store(cur, Ordering::Release);
        let r_out = if cur != exp {
            if self.futex.wait_timeout(&atom, exp, None) != FutexOutcome::ValueChanged { return Err("expected ValueChanged".into()); }
            "errFutexValueChanged"
        } else {
            let before = self.futex.waiter_count(&atom);
            let (q, a) = (Arc::clone(&self.futex), Arc::clone(&atom));
            let h = thread::spawn(move || q.wait_timeout(&a, exp, Some(Duration::from_secs(10))));
            while self.futex.waiter_count(&atom) <= before { thread::yield_now(); }
            self.waiters.push((addr, h));
            "okFutexWaiting"
        };
        if r_out != resp.outcome { return Err(format!("futexWait: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_fwake(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, addr: u64, count: usize) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"IoReactor","op":"futexWakeExact","addr":{addr},"count":{count}}}"#), Some(cov))?;
        let atom = self.atom_for(addr);
        let woken = self.futex.wake_exact(&atom, count);
        if Some(woken) != resp.state.get_usize("last_woken") || resp.outcome != "okFutexWoken" {
            return Err(format!("futexWakeExact mismatch: rust={woken}"));
        }
        let (mut rem, mut joined) = (Vec::with_capacity(self.waiters.len()), 0usize);
        for (a, h) in self.waiters.drain(..) {
            if a == addr && joined < woken {
                if h.join().map_err(|_| "panic".to_string())? != FutexOutcome::Woken { return Err("waiter not Woken".into()); }
                joined += 1;
            } else { rem.push((a, h)); }
        }
        self.waiters = rem;
        if joined != woken { return Err("joined != woken".into()); }
        self.assert_parity(&resp.state)
    }
}

impl Drop for ReactorHarness { fn drop(&mut self) { self.drain_waiters(); } }

pub fn run_reactor_mbt(oracle: &mut OracleClient, cov: &mut CoverageTracker, rng: &mut SplitMix64, random_steps: usize) -> Result<(), String> {
    // 1. Boundary corpus hitting ALL 16 reachable IoReactor cells (I01..I16).
    let mut h = ReactorHarness::reset(oracle, cov, 2, 2)?;
    h.step_grow(oracle, cov, 2)?; // I01
    h.step_enter_static(oracle, cov)?; // I02
    h.step_grow(oracle, cov, 1)?; // I03
    h.step_set_submitting(oracle, cov, true)?;
    h.step_submit(oracle, cov, 10, 0)?; // I05
    h.step_set_submitting(oracle, cov, false)?;
    h.step_poison(oracle, cov, 3)?; // I11
    h.step_submit(oracle, cov, 11, 3)?; // I08
    h.step_submit(oracle, cov, 12, 0)?; // I04
    h.step_submit(oracle, cov, 13, 0)?; // I07
    h.step_submit(oracle, cov, 14, 1)?; // I04
    h.step_submit(oracle, cov, 15, 2)?; // I06
    h.step_complete(oracle, cov, 12, false)?; // I09
    h.step_complete(oracle, cov, 14, true)?; // I10
    h.step_submit(oracle, cov, 16, 1)?; // I08
    h.step_submit(oracle, cov, 17, 0)?; // I04
    h.step_fwait(oracle, cov, 0x1000, 1, 7, 8)?; // I15
    h.step_fwait(oracle, cov, 0x1000, 2, 7, 7)?; // I14
    h.step_fwait(oracle, cov, 0x2000, 3, 5, 5)?; // I14 (colliding bucket)
    h.step_fwait(oracle, cov, 0x1000, 4, 7, 7)?; // I14
    h.step_fwake(oracle, cov, 0x1000, 1)?; // I16
    h.step_fwake(oracle, cov, 0x2000, 2)?; // I16
    h.step_fwake(oracle, cov, 0x1000, 5)?; // I16
    h.step_crash(oracle, cov, false)?; // I12
    h.step_submit(oracle, cov, 18, 0)?; // I08
    h.step_submit(oracle, cov, 19, 2)?; // I04
    h.step_crash(oracle, cov, true)?; // I12
    h.step_deinit(oracle, cov)?; // I13

    // 2. Seeded random lockstep fuzzing.
    let mut rf = ReactorHarness::reset(oracle, cov, 4, 3)?;
    let mut next_id = 100u32;
    for step in 0..random_steps {
        if step > 0 && (step % 250 == 0 || rf.phase == StaticPhase::Deinit) {
            rf = ReactorHarness::reset(oracle, cov, 3 + rng.range(5), 2 + rng.range(4))?;
        }
        let c = rng.range(100);
        if rf.phase == StaticPhase::Init {
            if c < 35 { rf.step_grow(oracle, cov, 1 + rng.range(2))?; } else { rf.step_enter_static(oracle, cov)?; }
        } else if c < 30 {
            next_id += 1; rf.step_submit(oracle, cov, next_id, rng.range(rf.slabs.len() + 1))?;
        } else if c < 52 {
            let id = if !rf.in_flight.is_empty() && rng.range(5) != 0 { rf.in_flight[rng.range(rf.in_flight.len())].op_id } else { 999_999 };
            rf.step_complete(oracle, cov, id, rng.range(8) == 0)?;
        } else if c < 60 { rf.step_set_submitting(oracle, cov, !rf.submitting)?; }
        else if c < 66 { rf.step_grow(oracle, cov, 1)?; }
        else if c < 72 { rf.step_poison(oracle, cov, rng.range(rf.slabs.len()))?; }
        else if c < 76 { rf.step_crash(oracle, cov, rng.gen_bool())?; }
        else if c < 78 { rf.step_deinit(oracle, cov)?; }
        else if c < 89 {
            let addr = [0x1000u64, 0x2000, 0x3000][rng.range(3)];
            let (cur, exp) = if rf.waiters.len() < 4 && rng.range(3) == 0 { (7, 7) } else { (7, 8) };
            rf.step_fwait(oracle, cov, addr, (step as u32) + 1, cur, exp)?;
        } else {
            rf.step_fwake(oracle, cov, [0x1000u64, 0x2000, 0x3000][rng.range(3)], 1 + rng.range(3))?;
        }
    }
    Ok(())
}
