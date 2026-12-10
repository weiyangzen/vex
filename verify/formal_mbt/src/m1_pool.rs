//! Lock-step fuzzer for Machine 1: `PoolU32` (`PoolU32Model` <-> `TaggedHandleTable`).

use vuro_hardening::tagged_handle::{
    HandleError, SlotState, TagRange, TaggedHandle, TaggedHandleTable, RETIRED_GEN,
};

use crate::json_mini::JsonVal;
use crate::oracle::{CoverageTracker, OracleClient, SplitMix64};

const PENULTIMATE_GEN: u32 = RETIRED_GEN - 1;

#[derive(Debug, Clone)]
struct OracleSlotView { state: SlotState, gen: u32, tag: u16 }

struct PoolHarness {
    table: TaggedHandleTable<u64>,
    max_slots: usize,
    o2r: Vec<u32>,
    oracle_slots: Vec<OracleSlotView>,
}

impl PoolHarness {
    fn reset(oracle: &mut OracleClient, cov: &mut CoverageTracker, max_slots: usize, seed_pen: bool) -> Result<Self, String> {
        let req = format!(r#"{{"machine":"PoolU32","op":"reset","max_slots":{max_slots},"seed_penultimate":{seed_pen}}}"#);
        let resp = oracle.step_raw(&req, Some(cov))?;
        if resp.outcome != "okReset" { return Err(format!("PoolU32 reset failed: {}", resp.outcome)); }
        let mut h = if seed_pen {
            let mut table = TaggedHandleTable::new();
            let th = table.alloc(99, 1).map_err(|e| format!("seed alloc: {e:?}"))?;
            table.set_gen_for_test(th.idx, PENULTIMATE_GEN).map_err(|e| format!("set_gen: {e:?}"))?;
            Self {
                table, max_slots: max_slots.max(1), o2r: vec![0],
                oracle_slots: vec![OracleSlotView { state: SlotState::Live, gen: PENULTIMATE_GEN, tag: 1 }],
            }
        } else {
            Self { table: TaggedHandleTable::new(), max_slots, o2r: Vec::new(), oracle_slots: Vec::new() }
        };
        h.assert_parity(&resp.state)?;
        Ok(h)
    }

    fn assert_parity(&mut self, state_json: &JsonVal) -> Result<(), String> {
        let slots = state_json.get("pool").unwrap_or(state_json).get("slots").and_then(JsonVal::as_arr)
            .ok_or("PoolU32 missing slots")?;
        if slots.len() != self.table.slot_count() || slots.len() != self.o2r.len() {
            return Err(format!("PoolU32 slot_count mismatch: o={} r={}", slots.len(), self.table.slot_count()));
        }
        self.oracle_slots.clear();
        let (mut live, mut zapped, mut retired) = (0usize, 0usize, 0usize);
        for (o_idx, sj) in slots.iter().enumerate() {
            let st = match sj.get_str("state").unwrap_or("") {
                "free" => SlotState::Free,
                "live" => { live += 1; SlotState::Live }
                "zapped" => { zapped += 1; SlotState::Zapped }
                "retired" => { retired += 1; SlotState::Retired }
                other => return Err(format!("unknown slot state: {other}")),
            };
            let gen = sj.get_u64("gen").ok_or("missing gen")? as u32;
            let tag = sj.get_u64("tag").ok_or("missing tag")? as u16;
            self.oracle_slots.push(OracleSlotView { state: st, gen, tag });
            let r_idx = self.o2r[o_idx];
            if self.table.slot_state(r_idx) != Some(st) {
                return Err(format!("slot {o_idx}(r={r_idx}) state mismatch: oracle={st:?} rust={:?}", self.table.slot_state(r_idx)));
            }
            if st == SlotState::Retired && self.table.slot_gen(r_idx) != Some(RETIRED_GEN) {
                return Err("retired slot rust gen != RETIRED_GEN".into());
            }
            if self.o2r.len() == 1 && st != SlotState::Zapped && self.table.slot_gen(r_idx) != Some(gen) {
                return Err(format!("single-slot gen mismatch: oracle={gen} rust={:?}", self.table.slot_gen(r_idx)));
            }
        }
        if (self.table.live_count(), self.table.zapped_count(), self.table.retired_count()) != (live, zapped, retired) {
            return Err(format!("PoolU32 counts mismatch: o=({live},{zapped},{retired})"));
        }
        Ok(())
    }

    fn resolve_handle(&self, o_idx: u32, gen_delta: i32, tag_ov: Option<u16>) -> (u32, u16, TaggedHandle) {
        if let Some(os) = self.oracle_slots.get(o_idx as usize) {
            let r_idx = self.o2r[o_idx as usize];
            let rg_cur = self.table.slot_gen(r_idx).unwrap_or(0);
            let og = os.gen.wrapping_add(gen_delta as u32);
            let rg = rg_cur.wrapping_add(gen_delta as u32);
            let tg = tag_ov.unwrap_or(os.tag);
            (og, tg, TaggedHandle::new(r_idx, rg, tg))
        } else {
            let tg = tag_ov.unwrap_or(1);
            (0, tg, TaggedHandle::new(o_idx, 0, tg))
        }
    }

    fn step_alloc(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, tag: u16, payload: u64) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"PoolU32","op":"alloc","tag":{tag},"payload":{payload}}}"#), Some(cov))?;
        let can_alloc = self.oracle_slots.iter().any(|s| s.state == SlotState::Free) || self.table.slot_count() < self.max_slots;
        if !can_alloc {
            if resp.outcome != "errFull" { return Err(format!("alloc expected errFull, got {}", resp.outcome)); }
        } else {
            let rh = self.table.alloc(payload, tag).map_err(|e| format!("rust alloc: {e:?}"))?;
            if resp.outcome != "okAlloc" { return Err(format!("alloc expected okAlloc, got {}", resp.outcome)); }
            let o_idx = resp.state.get("handle").and_then(|h| h.get_usize("idx")).ok_or("missing handle.idx")?;
            if o_idx == self.o2r.len() { self.o2r.push(rh.idx); }
            else if let Some(prev) = self.o2r.iter().position(|&r| r == rh.idx) { self.o2r.swap(o_idx, prev); }
            else { return Err(format!("unknown rust slot {}", rh.idx)); }
        }
        self.assert_parity(&resp.state)
    }

    fn step_get(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, o_idx: u32, gd: i32, tag_ov: Option<u16>, lo: u16, hi: u16) -> Result<(), String> {
        let (o_gen, o_tag, rh) = self.resolve_handle(o_idx, gd, tag_ov);
        let req = format!(r#"{{"machine":"PoolU32","op":"get","idx":{o_idx},"gen":{o_gen},"tag":{o_tag},"tag_lo":{lo},"tag_hi":{hi}}}"#);
        let resp = oracle.step_raw(&req, Some(cov))?;
        match (resp.outcome.as_str(), self.table.get(rh, TagRange::range(lo, hi))) {
            ("okGet", Ok(&v)) if Some(v) == resp.state.get_u64("payload") => {}
            ("errGenMismatch", Err(HandleError::StaleGeneration { .. }))
            | ("errTagMismatch", Err(HandleError::TagMismatch { .. }))
            | ("errNotLive", Err(HandleError::NotLive | HandleError::Zapped | HandleError::SlotRetired))
            | ("errOutOfBounds", Err(HandleError::OutOfBounds)) => {}
            (o, r) => return Err(format!("PoolU32 get mismatch: oracle={o} rust={r:?}")),
        }
        self.assert_parity(&resp.state)
    }

    fn step_free(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, o_idx: u32, gd: i32, tag_ov: Option<u16>) -> Result<(), String> {
        let (o_gen, o_tag, rh) = self.resolve_handle(o_idx, gd, tag_ov);
        let resp = oracle.step_raw(&format!(r#"{{"machine":"PoolU32","op":"free","idx":{o_idx},"gen":{o_gen},"tag":{o_tag}}}"#), Some(cov))?;
        match (resp.outcome.as_str(), self.table.free(rh, TagRange::ANY)) {
            ("okFreed" | "okRetired", Ok(_))
            | ("errGenMismatch", Err(HandleError::StaleGeneration { .. }))
            | ("errTagMismatch", Err(HandleError::TagMismatch { .. }))
            | ("errNotLive", Err(HandleError::NotLive | HandleError::Zapped | HandleError::SlotRetired))
            | ("errOutOfBounds", Err(HandleError::OutOfBounds)) => {}
            (o, r) => return Err(format!("PoolU32 free mismatch: oracle={o} rust={r:?}")),
        }
        self.assert_parity(&resp.state)
    }

    fn step_zap(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, o_idx: u32) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"PoolU32","op":"zap","idx":{o_idx}}}"#), Some(cov))?;
        if let Some(os) = self.oracle_slots.get(o_idx as usize) {
            let r_idx = self.o2r[o_idx as usize];
            if os.state == SlotState::Live {
                let pen = self.table.slot_gen(r_idx) == Some(PENULTIMATE_GEN);
                self.table.zap(r_idx).map_err(|e| format!("rust zap: {e:?}"))?;
                if pen {
                    if self.table.sweep_zapped() != (0, 1) || resp.outcome != "okRetired" {
                        return Err(format!("penultimate zap mismatch: {}", resp.outcome));
                    }
                } else if resp.outcome != "okZapped" {
                    return Err(format!("zap expected okZapped, got {}", resp.outcome));
                }
            } else {
                if resp.outcome != "errNotLive" { return Err(format!("non-live zap: {}", resp.outcome)); }
                if os.state == SlotState::Retired && self.table.zap(r_idx) != Err(HandleError::SlotRetired) {
                    return Err("retired zap must return SlotRetired".into());
                }
            }
        } else if self.table.zap(o_idx) != Err(HandleError::OutOfBounds) || resp.outcome != "errOutOfBounds" {
            return Err(format!("oob zap mismatch: {}", resp.outcome));
        }
        self.assert_parity(&resp.state)
    }

    fn step_reclaim(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, o_idx: u32) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"PoolU32","op":"reclaim","idx":{o_idx}}}"#), Some(cov))?;
        let is_zapped = self.oracle_slots.get(o_idx as usize).is_some_and(|s| s.state == SlotState::Zapped);
        let sw = self.table.sweep_zapped();
        if is_zapped {
            if (resp.outcome == "okReclaimed" && sw != (1, 0)) || (resp.outcome == "okRetired" && sw != (0, 1)) {
                return Err(format!("reclaim mismatch: sw={sw:?} oracle={}", resp.outcome));
            }
        } else if sw != (0, 0) || !matches!(resp.outcome.as_str(), "errNotZapped" | "errOutOfBounds") {
            return Err(format!("non-zapped reclaim mismatch: sw={sw:?} oracle={}", resp.outcome));
        }
        self.assert_parity(&resp.state)
    }
}

pub fn run_pool_mbt(oracle: &mut OracleClient, cov: &mut CoverageTracker, rng: &mut SplitMix64, random_steps: usize) -> Result<(), String> {
    // 1. Direct u32::MAX - 2 -> u32::MAX - 1 -> RETIRED_GEN wraparound audit.
    let mut t = TaggedHandleTable::with_initial_gen(RETIRED_GEN - 2).map_err(|e| format!("{e:?}"))?;
    let h1 = t.alloc(10u64, 7).unwrap();
    assert_eq!((h1.gen, t.free(h1, TagRange::exact(7))), (RETIRED_GEN - 2, Ok(10)));
    let h2 = t.alloc(20u64, 7).unwrap();
    assert_eq!((h2.idx, h2.gen, t.free(h2, TagRange::exact(7))), (0, RETIRED_GEN - 1, Ok(20)));
    assert_eq!((t.slot_state(0), t.slot_gen(0), t.get(h1, TagRange::ANY)), (Some(SlotState::Retired), Some(RETIRED_GEN), Err(HandleError::SlotRetired)));
    let h3 = t.alloc(30u64, 7).unwrap();
    t.set_gen_for_test(h3.idx, RETIRED_GEN - 1).unwrap();
    assert_eq!((t.zap(h3.idx), t.sweep_zapped()), (Ok(Some(30)), (0, 1)));

    // 2. Boundary corpus covering ALL 16 reachable PoolU32 cells (P01..P16).
    let mut h = PoolHarness::reset(oracle, cov, 2, false)?;
    h.step_alloc(oracle, cov, 10, 1001)?; // P01
    h.step_alloc(oracle, cov, 20, 2002)?; // P01
    h.step_alloc(oracle, cov, 30, 3003)?; // P02
    h.step_get(oracle, cov, 0, 0, None, 5, 15)?; // P03
    h.step_get(oracle, cov, 0, 1, None, 0, 100)?; // P04
    h.step_get(oracle, cov, 0, 0, None, 11, 20)?; // P05
    h.step_get(oracle, cov, 0, 0, Some(99), 0, 100)?; // P05
    h.step_get(oracle, cov, 99, 0, Some(1), 0, 100)?; // P09
    h.step_free(oracle, cov, 0, 1, None)?; // P12
    h.step_free(oracle, cov, 0, 0, Some(99))?; // P12
    h.step_free(oracle, cov, 0, 0, None)?; // P10
    h.step_get(oracle, cov, 0, 0, Some(10), 0, 100)?; // P06
    h.step_zap(oracle, cov, 1)?; // P13
    h.step_get(oracle, cov, 1, 0, Some(20), 0, 100)?; // P07
    h.step_reclaim(oracle, cov, 1)?; // P15

    let mut hp = PoolHarness::reset(oracle, cov, 1, true)?;
    hp.step_free(oracle, cov, 0, 0, None)?; // P11
    hp.step_get(oracle, cov, 0, 0, Some(1), 0, 10)?; // P08
    hp.step_reclaim(oracle, cov, 0)?; // P16
    hp.step_alloc(oracle, cov, 5, 55)?; // P02

    let mut hz = PoolHarness::reset(oracle, cov, 1, true)?;
    hz.step_zap(oracle, cov, 0)?; // P14
    hz.step_get(oracle, cov, 0, 0, Some(1), 0, 10)?; // P08
    hz.step_reclaim(oracle, cov, 0)?; // P16

    // 3. Deterministic seeded random lockstep fuzzing.
    let mut rf = PoolHarness::reset(oracle, cov, 6, false)?;
    for step in 0..random_steps {
        if step > 0 && step % 350 == 0 {
            rf = PoolHarness::reset(oracle, cov, 2 + rng.range(6), rng.range(6) == 0)?;
            continue;
        }
        let n = rf.oracle_slots.len();
        let choice = rng.range(100);
        if choice < 25 {
            rf.step_alloc(oracle, cov, 1 + rng.range(32) as u16, rng.next_u64() & 0xFFFF_FFFF)?;
        } else if choice < 58 {
            let idx = if n == 0 || rng.range(8) == 0 { (n + rng.range(3)) as u32 } else { rng.range(n) as u32 };
            let (lo, hi) = if rng.range(5) == 0 { (20, 35) } else { (0, 64) };
            rf.step_get(oracle, cov, idx, i32::from(rng.range(4) == 0), (rng.range(5) == 0).then_some(60), lo, hi)?;
        } else if choice < 78 {
            let idx = if n == 0 { 0 } else { rng.range(n + 1) as u32 };
            rf.step_free(oracle, cov, idx, i32::from(rng.range(4) == 0), (rng.range(5) == 0).then_some(61))?;
        } else if choice < 90 && rf.table.zapped_count() == 0 && n > 0 {
            rf.step_zap(oracle, cov, rng.range(n) as u32)?;
        } else if let Some(zi) = rf.oracle_slots.iter().position(|s| s.state == SlotState::Zapped) {
            rf.step_reclaim(oracle, cov, zi as u32)?;
        } else {
            rf.step_reclaim(oracle, cov, if n == 0 { 0 } else { rng.range(n) as u32 })?;
        }
    }
    Ok(())
}
