//! Lock-step fuzzer for Machine 2: `PerceusI32` (`PerceusI32Model` <-> `vuro_runtime_mem::perceus`).

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::Ordering;

use vuro_runtime_mem::c_abi::{
    vuro_perceus_alloc, vuro_perceus_alloc_at, vuro_perceus_drop, vuro_perceus_drop_reuse,
    vuro_perceus_dup, vuro_perceus_free_token, vuro_perceus_is_unique, vuro_perceus_make_shared,
    vuro_perceus_rc,
};
use vuro_runtime_mem::perceus::{PerceusHeader, PerceusStats, RC_STICKY_THRESHOLD};

use crate::json_mini::JsonVal;
use crate::oracle::{CoverageTracker, OracleClient, SplitMix64};

struct PerceusHarness { payload: *mut c_void, alive: bool, writes: u64 }

impl PerceusHarness {
    fn reset(oracle: &mut OracleClient, cov: &mut CoverageTracker, rc: i32, alive: bool) -> Result<Self, String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"PerceusI32","op":"reset","rc":{rc},"alive":{alive}}}"#), Some(cov))?;
        if resp.outcome != "okReset" { return Err(format!("PerceusI32 reset: {}", resp.outcome)); }
        let payload = if alive {
            let p = unsafe { vuro_perceus_alloc(16, 1, 0) };
            if p.is_null() { return Err("vuro_perceus_alloc failed".into()); }
            let real_rc = if rc == i32::MIN { RC_STICKY_THRESHOLD } else if rc == i32::MIN + 1 { RC_STICKY_THRESHOLD + 1 } else { rc };
            unsafe {
                let hdr = (p as *mut u8).sub(size_of::<PerceusHeader>()) as *const PerceusHeader;
                (*hdr).rc.store(real_rc, Ordering::Relaxed);
                *(p as *mut u64) = 0;
            }
            p
        } else { std::ptr::null_mut() };
        let h = Self { payload, alive, writes: 0 };
        h.assert_parity(&resp.state_class, &resp.state)?;
        Ok(h)
    }

    fn real_class(&self) -> &'static str {
        if !self.alive { return "freed"; }
        let rc = unsafe { vuro_perceus_rc(self.payload) };
        if rc == 0 { "unique" } else if rc > 0 { "localShared" } else if rc <= RC_STICKY_THRESHOLD { "sticky" } else { "atomicShared" }
    }

    fn assert_parity(&self, o_cls: &str, st: &JsonVal) -> Result<(), String> {
        let (o_alive, o_rc, o_w) = (st.get_bool("alive").ok_or("alive")?, st.get_i32("rc").ok_or("rc")?, st.get_u64("writes").ok_or("writes")?);
        if self.alive != o_alive || self.real_class() != o_cls || self.writes != o_w {
            return Err(format!("PerceusI32 mismatch: o=({o_alive},{o_cls},{o_rc},{o_w}) r=({},{},{})", self.alive, self.real_class(), self.writes));
        }
        if self.alive && o_cls != "sticky" {
            let r_rc = unsafe { vuro_perceus_rc(self.payload) };
            if !(o_rc == i32::MIN + 1 && r_rc == RC_STICKY_THRESHOLD + 1) && o_rc > RC_STICKY_THRESHOLD && r_rc != o_rc {
                return Err(format!("PerceusI32 rc mismatch: oracle={o_rc} rust={r_rc}"));
            }
        }
        Ok(())
    }

    fn step(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, op: &str) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"PerceusI32","op":"{op}"}}"#), Some(cov))?;
        let r_out = if !self.alive { "errFreed" } else {
            let pre_rc = unsafe { vuro_perceus_rc(self.payload) };
            let pre_sticky = pre_rc <= RC_STICKY_THRESHOLD;
            let snap = PerceusStats::snapshot();
            match op {
                "dup" => {
                    unsafe { vuro_perceus_dup(self.payload); }
                    let (post_rc, d) = (unsafe { vuro_perceus_rc(self.payload) }, PerceusStats::since(snap));
                    if pre_sticky {
                        if post_rc != pre_rc { return Err("sticky dup mutated rc".into()); }
                        "okStickyNoop"
                    } else if pre_rc >= 0 {
                        if d.atomic_rmws != 0 { return Err("local dup used atomic RMW".into()); }
                        if post_rc <= RC_STICKY_THRESHOLD { "okSaturatedSticky" } else { "okLocalDup" }
                    } else {
                        if d.atomic_rmws != 1 { return Err("atomic dup RMW != 1".into()); }
                        if post_rc <= RC_STICKY_THRESHOLD { "okSaturatedSticky" } else { "okAtomicDup" }
                    }
                }
                "drop" => {
                    let freed = unsafe { vuro_perceus_drop(self.payload) };
                    let d = PerceusStats::since(snap);
                    if pre_sticky { if freed { return Err("sticky freed!".into()); } "okStickyNoop" }
                    else if pre_rc == 0 {
                        if !freed || d.atomic_rmws != 0 { return Err("unique drop err".into()); }
                        self.payload = std::ptr::null_mut(); self.alive = false; "okFreed"
                    } else if pre_rc > 0 {
                        if freed || d.atomic_rmws != 0 { return Err("local drop err".into()); } "okLocalDec"
                    } else if pre_rc == -1 {
                        if !freed || d.atomic_rmws != 1 { return Err("last atomic drop err".into()); }
                        self.payload = std::ptr::null_mut(); self.alive = false; "okFreed"
                    } else {
                        if freed || d.atomic_rmws != 1 { return Err("atomic drop err".into()); } "okAtomicDec"
                    }
                }
                "dropReuse" => {
                    let orig = self.payload;
                    let tok = unsafe { vuro_perceus_drop_reuse(self.payload) };
                    let d = PerceusStats::since(snap);
                    if pre_sticky { if !tok.is_null() { return Err("sticky reuse token!".into()); } "okStickyNoop" }
                    else if pre_rc == 0 {
                        if tok != orig || d.atomic_rmws != 0 { return Err("unique dropReuse err".into()); }
                        let s2 = PerceusStats::snapshot();
                        let reused = unsafe { vuro_perceus_alloc_at(tok, 16, 1, 0) };
                        let d2 = PerceusStats::since(s2);
                        if reused != orig || d2.reuse_hits != 1 || d2.allocs != 0 { return Err(format!("FBIP reuse err: {d2:?}")); }
                        self.payload = reused; "okReuseToken"
                    } else if pre_rc == -1 {
                        if tok != orig || d.atomic_rmws != 1 { return Err("final atomic dropReuse err".into()); }
                        unsafe { vuro_perceus_free_token(tok); }
                        self.payload = std::ptr::null_mut(); self.alive = false; "okFreed"
                    } else {
                        if !tok.is_null() { return Err("non-unique reuse token!".into()); } "okDropNoReuse"
                    }
                }
                "promoteAtomic" => {
                    unsafe { vuro_perceus_make_shared(self.payload); }
                    let post_rc = unsafe { vuro_perceus_rc(self.payload) };
                    if pre_sticky { "okStickyNoop" }
                    else if pre_rc < 0 { if post_rc != pre_rc { return Err("atomic promote mutated".into()); } "okAlreadyAtomic" }
                    else if post_rc <= RC_STICKY_THRESHOLD { "okSaturatedSticky" }
                    else { if post_rc >= 0 { return Err("promote did not go negative".into()); } "okPromoted" }
                }
                "writeUnique" => {
                    if pre_rc == 0 {
                        if !unsafe { vuro_perceus_is_unique(self.payload) } { return Err("rc==0 not unique".into()); }
                        self.writes += 1; unsafe { *(self.payload as *mut u64) = self.writes; }
                        "okWriteUnique"
                    } else { "errNotUnique" }
                }
                other => return Err(format!("unknown op {other}")),
            }
        };
        if r_out != resp.outcome { return Err(format!("PerceusI32 {op}: oracle={} rust={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state_class, &resp.state)
    }
}

impl Drop for PerceusHarness {
    fn drop(&mut self) {
        if self.alive && !self.payload.is_null() { unsafe { vuro_perceus_free_token(self.payload); } }
    }
}

pub fn run_perceus_mbt(oracle: &mut OracleClient, cov: &mut CoverageTracker, rng: &mut SplitMix64, random_steps: usize) -> Result<(), String> {
    // 1. Boundary corpus covering ALL 20 reachable PerceusI32 cells (R01..R20).
    let mut h = PerceusHarness::reset(oracle, cov, 0, true)?;
    for op in ["writeUnique", "dropReuse", "dup", "dup", "writeUnique", "drop", "dropReuse", "drop", "dup", "writeUnique"] {
        h.step(oracle, cov, op)?;
    }
    let mut ha = PerceusHarness::reset(oracle, cov, 0, true)?;
    for op in ["promoteAtomic", "dup", "dup", "promoteAtomic", "writeUnique", "drop", "dropReuse", "drop"] {
        ha.step(oracle, cov, op)?;
    }
    let mut hb = PerceusHarness::reset(oracle, cov, 1, true)?;
    for op in ["promoteAtomic", "drop", "dropReuse"] { hb.step(oracle, cov, op)?; }
    let mut hmax = PerceusHarness::reset(oracle, cov, i32::MAX, true)?;
    for op in ["dup", "dup", "drop", "dropReuse", "promoteAtomic", "writeUnique"] { hmax.step(oracle, cov, op)?; }
    let mut hmin = PerceusHarness::reset(oracle, cov, i32::MIN + 1, true)?;
    for op in ["dup", "drop"] { hmin.step(oracle, cov, op)?; }

    // 2. Seeded random lockstep fuzzing.
    let ops = ["dup", "drop", "dropReuse", "promoteAtomic", "writeUnique"];
    let mut cur = PerceusHarness::reset(oracle, cov, 0, true)?;
    for step in 0..random_steps {
        if !cur.alive && rng.range(3) != 0 {
            match rng.range(10) {
                0 => { cur = PerceusHarness::reset(oracle, cov, i32::MAX, true)?; cur.step(oracle, cov, "dup")?; continue; }
                1 => cur = PerceusHarness::reset(oracle, cov, i32::MIN + 1, true)?,
                2 => cur = PerceusHarness::reset(oracle, cov, i32::MIN, true)?,
                3 => cur = PerceusHarness::reset(oracle, cov, -3, true)?,
                4 => cur = PerceusHarness::reset(oracle, cov, 2, true)?,
                _ => cur = PerceusHarness::reset(oracle, cov, 0, true)?,
            }
        } else if step > 0 && step % 160 == 0 {
            cur = PerceusHarness::reset(oracle, cov, 0, true)?;
        }
        cur.step(oracle, cov, ops[rng.range(ops.len())])?;
    }
    Ok(())
}
