//! Lock-step fuzzer for Machine 4: `SandboxLease`
//! (`SandboxLeaseModel` <-> `VirtualCage`, `SandboxQuota`, `VuroStackGuard`, `ReentryGuard`, `TerminationState`, `ExternalBufferLease`).

use vuro_hardening::buffer_lease::{
    AtomicOrder, BufferState, ExternalBufferLease, LeaseError, LeaseToken, MAX_WASM_PAGES, WASM_PAGE_SIZE,
};
use vuro_hardening::cage::{cage_page_size, CageRegion, VirtualCage};
use vuro_hardening::quota::{QuotaError, SandboxQuota, MAX_RECLAIM_RETRIES};
use vuro_hardening::stack_guard::{
    InterruptLevel, PollAction, ReentryGuard, TerminationState, VuroStackGuard,
    INTERRUPT_ALL_MASK, INTERRUPT_API, INTERRUPT_TERMINATE, INTERRUPT_WATCHDOG, K_INTERRUPT_LIMIT,
};

use crate::json_mini::JsonVal;
use crate::oracle::{CoverageTracker, OracleClient, SplitMix64};

const PAYLOAD_START: u64 = 0x2000;
const REAL_LIMIT: usize = 0x1_0000;

struct SandboxHarness {
    cage: VirtualCage, region: CageRegion,
    quota: SandboxQuota, soft_limit: u64, hard_limit: u64, reclaim_retries: u32,
    guard: VuroStackGuard, term: TerminationState, reentry_mask: u8, interrupt_level: InterruptLevel,
    buf_state: BufferState, buf_len: u64, buf_max_pages: u64,
    buf: ExternalBufferLease, wasm_buf: Option<ExternalBufferLease>,
    lease_tokens: Vec<LeaseToken>, wasm_tokens: Vec<LeaseToken>, detach_epoch: u64,
}

impl SandboxHarness {
    fn parse_bs(s: &str) -> BufferState {
        match s {
            "pinned" => BufferState::Pinned, "detached" => BufferState::Detached,
            "outOfBounds" => BufferState::OutOfBounds, "shared" => BufferState::Shared,
            "immutable" => BufferState::Immutable, _ => BufferState::Attached,
        }
    }

    fn bs_str(s: BufferState) -> &'static str {
        match s {
            BufferState::Attached => "attached", BufferState::Pinned => "pinned",
            BufferState::Detached => "detached", BufferState::OutOfBounds => "outOfBounds",
            BufferState::Shared => "shared", BufferState::Immutable => "immutable",
        }
    }

    fn reset(oracle: &mut OracleClient, cov: &mut CoverageTracker, soft: u64, hard: u64, bs: &str, len: u64, max_p: u64) -> Result<Self, String> {
        let req = format!(r#"{{"machine":"SandboxLease","op":"reset","soft_limit":{soft},"hard_limit":{hard},"buf_state":"{bs}","buf_len":{len},"buf_max_pages":{max_p}}}"#);
        let resp = oracle.step_raw(&req, Some(cov))?;
        let capped_p = max_p.min(MAX_WASM_PAGES as u64);
        let clamped_len = len.min(capped_p * WASM_PAGE_SIZE as u64);
        let clamped_soft = soft.min(hard);
        let mut cage = VirtualCage::new((hard as usize).max(cage_page_size()), 1).map_err(|e| format!("{e:?}"))?;
        let region = cage.alloc_region((hard as usize).max(1)).map_err(|e| format!("{e:?}"))?;
        if !cage.meta_is_out_of_band() || cage.is_executable() { return Err("cage W^X / OOB violated".into()); }
        let quota = SandboxQuota::new(clamped_soft as usize, (hard as usize).max(1)).map_err(|e| format!("{e:?}"))?;
        let st = Self::parse_bs(bs);
        let max_b = (capped_p as usize).saturating_mul(WASM_PAGE_SIZE);
        let buf = match st {
            BufferState::Shared => ExternalBufferLease::new_shared(clamped_len as usize),
            BufferState::Immutable => { let mut b = ExternalBufferLease::new_attached(clamped_len as usize); b.freeze_immutable().unwrap(); b }
            BufferState::Detached => { let mut b = ExternalBufferLease::new_attached(clamped_len as usize); b.detach().unwrap(); b }
            BufferState::OutOfBounds => { let mut b = ExternalBufferLease::new_attached(clamped_len as usize); b.mark_out_of_bounds().unwrap(); b }
            _ => ExternalBufferLease::new_resizable(clamped_len as usize, max_b.max(clamped_len as usize)).map_err(|e| format!("{e:?}"))?,
        };
        let wasm_buf = matches!(st, BufferState::Attached | BufferState::Pinned)
            .then(|| ExternalBufferLease::new_wasm_memory((clamped_len as usize / WASM_PAGE_SIZE) as u32, capped_p as u32).unwrap());
        let h = Self {
            cage, region, quota, soft_limit: clamped_soft, hard_limit: hard, reclaim_retries: 0,
            guard: VuroStackGuard::new(REAL_LIMIT), term: TerminationState::new(), reentry_mask: 0,
            interrupt_level: InterruptLevel::AnyEffect, buf_state: st, buf_len: clamped_len,
            buf_max_pages: capped_p, buf, wasm_buf, lease_tokens: Vec::new(), wasm_tokens: Vec::new(), detach_epoch: 0,
        };
        h.assert_parity(&resp.state)?;
        Ok(h)
    }

    fn assert_parity(&self, st: &JsonVal) -> Result<(), String> {
        if st.get_u64("used_bytes") != Some(self.quota.used_bytes() as u64)
            || st.get_u64("reclaim_retries") != Some(self.reclaim_retries as u64)
            || st.get_bool("terminating") != Some(self.term.is_terminating())
            || st.get_u64("call_depth") != Some(self.term.call_depth() as u64)
            || st.get_u64("try_depth") != Some(self.term.try_depth() as u64)
            || st.get_u64("reentry_mask") != Some(self.reentry_mask as u64)
            || st.get_str("buf_state") != Some(Self::bs_str(self.buf_state))
            || st.get_u64("buf_byte_len") != Some(self.buf_len)
            || st.get_usize("active_leases") != Some(self.lease_tokens.len())
            || st.get_u64("detach_epoch") != Some(self.detach_epoch)
        {
            return Err(format!("SandboxLease parity mismatch: oracle={st:?}"));
        }
        let al = self.guard.active_limit();
        if self.quota.used_bytes() > self.quota.hard_limit()
            || (al != REAL_LIMIT && al != K_INTERRUPT_LIMIT)
            || self.buf.active_leases() as usize != self.lease_tokens.len()
        {
            return Err("SandboxLease hard invariant violated".into());
        }
        Ok(())
    }

    fn reentry_blocked(&self, f: impl FnOnce(&ReentryGuard) -> bool) -> bool {
        let rg = ReentryGuard::new(); let _s = rg.disallow(self.reentry_mask); f(&rg)
    }

    fn step_alloc(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, bytes: u64, recl: u64) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"SandboxLease","op":"allocBytes","bytes":{bytes},"reclaimable":{recl}}}"#), Some(cov))?;
        let r_out = if self.reentry_blocked(|rg| rg.check_alloc().is_err()) { "errReentryForbidden" } else {
            let ub = self.quota.used_bytes() as u64;
            if bytes <= self.hard_limit - ub {
                let res = self.quota.try_reserve(bytes as usize).map_err(|e| format!("{e:?}"))?;
                self.reclaim_retries = 0;
                if res.soft_limit_crossed != (res.used_after as u64 >= self.soft_limit) { return Err("soft_limit_crossed err".into()); }
                if res.used_after as u64 > self.soft_limit { "okAllocSoftPressure" } else { "okAlloc" }
            } else {
                let r_amt = recl.min(ub);
                let ok_recl = self.reclaim_retries < MAX_RECLAIM_RETRIES && bytes <= self.hard_limit - (ub - r_amt);
                let mut offered = false;
                match self.quota.reserve_with_reclaim(bytes as usize, |_| if ok_recl && !offered { offered = true; r_amt as usize } else { 0 }) {
                    Ok(_) => { self.reclaim_retries += 1; "okAllocAfterReclaim" }
                    Err(QuotaError::QuotaExceeded { .. }) => {
                        if self.quota.used_bytes() as u64 != ub { return Err("quota rollback failed!".into()); }
                        self.reclaim_retries = (self.reclaim_retries + 1).min(MAX_RECLAIM_RETRIES);
                        "errQuotaExceeded"
                    }
                    Err(e) => return Err(format!("{e:?}")),
                }
            }
        };
        if r_out != resp.outcome { return Err(format!("allocBytes: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_free(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, bytes: u64) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"SandboxLease","op":"freeBytes","bytes":{bytes}}}"#), Some(cov))?;
        self.quota.release(bytes as usize); self.reclaim_retries = 0;
        if resp.outcome != "okFreed" { return Err(format!("freeBytes: {}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_access(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, addr: u64, len: u64) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"SandboxLease","op":"accessPayload","addr":{addr},"len":{len}}}"#), Some(cov))?;
        let r_out = if addr < PAYLOAD_START {
            let probe = self.cage.usable_range().0 - ((PAYLOAD_START - addr) as usize).min(self.cage.guard_bytes()).max(1);
            if !self.cage.is_in_guard(probe) || self.cage.contains_range(probe, len as usize) { return Err("cage guard err".into()); }
            "errGuardPageViolation"
        } else if self.cage.checked_slice(self.region, (addr - PAYLOAD_START) as usize, len as usize).is_ok() {
            "okPayloadAccess"
        } else { "errGuardPageViolation" };
        if r_out != resp.outcome { return Err(format!("accessPayload: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_req_int(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, lvl_s: &str) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"SandboxLease","op":"requestInterrupt","level":"{lvl_s}"}}"#), Some(cov))?;
        let (lvl, flag) = match lvl_s {
            "terminateOnly" => (InterruptLevel::TerminateOnly, INTERRUPT_TERMINATE),
            "noHeapWrites" => (InterruptLevel::NoHeapWrites, INTERRUPT_WATCHDOG),
            _ => (InterruptLevel::AnyEffect, INTERRUPT_API),
        };
        if lvl < self.interrupt_level { self.interrupt_level = lvl; }
        if lvl == InterruptLevel::TerminateOnly { self.term.request_termination(); }
        self.guard.request_interrupt(flag);
        if self.guard.active_limit() != K_INTERRUPT_LIMIT || self.guard.poll_watchdog(InterruptLevel::AnyEffect, REAL_LIMIT + 0x1000) == PollAction::Continue {
            return Err("stack guard failed to arm".into());
        }
        self.assert_parity(&resp.state)
    }

    fn step_clear_int(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker) -> Result<(), String> {
        let resp = oracle.step_raw(r#"{"machine":"SandboxLease","op":"clearInterrupt"}"#, Some(cov))?;
        let r_out = if self.term.is_terminating() { "errTerminationActive" } else {
            self.guard.clear_interrupt(INTERRUPT_ALL_MASK); self.interrupt_level = InterruptLevel::AnyEffect;
            if self.guard.active_limit() != REAL_LIMIT { return Err("clear_interrupt did not restore".into()); }
            "okInterruptCleared"
        };
        if r_out != resp.outcome { return Err(format!("clearInterrupt: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_stack_op(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, op: &str, arg: u8) -> Result<(), String> {
        let req = match op {
            "popTryFrame" => format!(r#"{{"machine":"SandboxLease","op":"popTryFrame","try_swallow":{}}}"#, arg != 0),
            "setReentryBits" => format!(r#"{{"machine":"SandboxLease","op":"setReentryBits","bits":{arg}}}"#),
            _ => format!(r#"{{"machine":"SandboxLease","op":"{op}"}}"#),
        };
        let resp = oracle.step_raw(&req, Some(cov))?;
        let r_out = match op {
            "enterCall" => if self.reentry_blocked(|rg| rg.check_host_call().is_err()) { "errReentryForbidden" } else { self.term.enter_call(); "okCallEntered" },
            "exitCall" => if self.term.call_depth() == 0 { "errNoActiveCall" } else { self.term.exit_call(); "okCallExited" },
            "pushTryFrame" => { self.term.push_try(); "okTryPushed" }
            "popTryFrame" => if self.term.try_depth() == 0 { "errNoTryFrame" } else {
                let prop = self.term.pop_try();
                if self.term.is_terminating() && self.term.call_depth() > 0 { if !prop { return Err("termination swallowed!".into()); } "okPropagateTermination" } else { "okTryPopped" }
            },
            "resetTermination" => if self.term.call_depth() > 0 {
                if self.term.cancel_terminate_execution().is_ok() { return Err("reset succeeded while nested!".into()); }
                "errCallStackNotUnwound"
            } else {
                let td = self.term.try_depth();
                for _ in 0..td { self.term.pop_try(); }
                self.term.cancel_terminate_execution().map_err(|e| format!("{e:?}"))?;
                for _ in 0..td { self.term.push_try(); }
                self.guard.clear_interrupt(INTERRUPT_ALL_MASK); self.interrupt_level = InterruptLevel::AnyEffect;
                "okTerminationReset"
            },
            "setReentryBits" => {
                let rg = ReentryGuard::new(); { let _s = rg.disallow(arg); assert_eq!(rg.active_bits(), arg & 7); }
                assert_eq!(rg.active_bits(), 0);
                self.reentry_mask = arg & 7; "okReentryMaskUpdated"
            }
            _ => unreachable!(),
        };
        if r_out != resp.outcome { return Err(format!("{op}: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_acquire(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, want_mut: bool) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"SandboxLease","op":"acquireLease","want_mut":{want_mut}}}"#), Some(cov))?;
        let r_out = match self.buf_state {
            BufferState::Detached => { assert_eq!(self.buf.acquire_lease(), Err(LeaseError::Detached)); "errBufDetached" }
            BufferState::OutOfBounds => { assert_eq!(self.buf.acquire_lease(), Err(LeaseError::OutOfBounds)); "errBufOob" }
            BufferState::Shared if want_mut => { assert_eq!(self.buf.as_mut_slice(), Err(LeaseError::SharedRequiresAtomic)); "errSharedNoMutSlice" }
            BufferState::Immutable if want_mut => { assert_eq!(self.buf.as_mut_slice(), Err(LeaseError::ImmutableBuffer)); "errImmutableNoMut" }
            _ if self.buf_len == 0 => { if !self.buf.is_backing_disposed() { return Err("0-len not disposed".into()); } "okZeroLenImmediate" }
            BufferState::Shared => {
                self.buf.atomic_store_u8(0, 0x5A, AtomicOrder::Release).unwrap();
                assert_eq!(self.buf.atomic_load_u8(0, AtomicOrder::Acquire), Ok(0x5A));
                self.lease_tokens.push(self.buf.acquire_lease().unwrap()); "okLeaseAcquired"
            }
            BufferState::Immutable => { self.lease_tokens.push(self.buf.acquire_lease().unwrap()); "okLeaseAcquired" }
            BufferState::Attached | BufferState::Pinned => {
                self.lease_tokens.push(self.buf.acquire_lease().unwrap());
                if let Some(ref mut wb) = self.wasm_buf { self.wasm_tokens.push(wb.acquire_lease().unwrap()); }
                self.buf_state = BufferState::Pinned; "okLeaseAcquired"
            }
        };
        if r_out != resp.outcome { return Err(format!("acquireLease: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_release(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker) -> Result<(), String> {
        let resp = oracle.step_raw(r#"{"machine":"SandboxLease","op":"releaseLease"}"#, Some(cov))?;
        let r_out = if let Some(tok) = self.lease_tokens.pop() {
            self.buf.release_lease(tok).unwrap();
            if let (Some(wt), Some(wb)) = (self.wasm_tokens.pop(), self.wasm_buf.as_mut()) { wb.release_lease(wt).unwrap(); }
            if self.lease_tokens.is_empty() && self.buf_state == BufferState::Pinned { self.buf_state = BufferState::Attached; }
            "okLeaseReleased"
        } else { assert_eq!(self.buf.release_lease(LeaseToken { epoch: self.buf.epoch() }), Err(LeaseError::InvalidLease)); "errNoActiveLease" };
        if r_out != resp.outcome { return Err(format!("releaseLease: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_detach(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker) -> Result<(), String> {
        let resp = oracle.step_raw(r#"{"machine":"SandboxLease","op":"detachBuffer"}"#, Some(cov))?;
        let r_out = match self.buf.detach() {
            Ok(()) => { if let Some(wb) = self.wasm_buf.as_mut() { let _ = wb.detach(); } self.buf_state = BufferState::Detached; self.buf_len = 0; self.detach_epoch += 1; "okDetached" }
            Err(LeaseError::LeaseBusy { .. }) => "errLeasesActive",
            Err(LeaseError::SharedCannotDetach | LeaseError::ImmutableBuffer) => if !self.lease_tokens.is_empty() { "errLeasesActive" } else { "errCannotDetach" }
            Err(e) => return Err(format!("detach: {e:?}")),
        };
        if r_out != resp.outcome { return Err(format!("detach: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_resize(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, new_len: u64) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"SandboxLease","op":"resizeBuffer","new_len":{new_len}}}"#), Some(cov))?;
        let r_out = if !self.lease_tokens.is_empty() {
            if self.buf_state == BufferState::Pinned { assert!(matches!(self.buf.resize(new_len as usize), Err(LeaseError::LeaseBusy { .. }))); }
            "errLeasesActive"
        } else {
            match self.buf.resize(new_len as usize) {
                Ok(()) => {
                    let old = self.buf_len; self.buf_len = new_len; self.detach_epoch += 1;
                    if new_len < old && new_len == 0 && self.buf_state != BufferState::Shared {
                        self.buf.mark_out_of_bounds().unwrap(); self.buf_state = BufferState::OutOfBounds; self.wasm_buf = None;
                    } else if self.buf_state == BufferState::Attached {
                        self.wasm_buf = Some(ExternalBufferLease::new_wasm_memory((new_len as usize / WASM_PAGE_SIZE) as u32, self.buf_max_pages as u32).unwrap());
                    }
                    "okResized"
                }
                Err(LeaseError::Detached | LeaseError::ImmutableBuffer) => "errCannotResize",
                Err(LeaseError::OutOfBounds) => "errResizeExceedsMax",
                Err(LeaseError::LeaseBusy { .. }) => "errLeasesActive",
                Err(e) => return Err(format!("resize: {e:?}")),
            }
        };
        if r_out != resp.outcome { return Err(format!("resize: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }

    fn step_wasm_grow(&mut self, oracle: &mut OracleClient, cov: &mut CoverageTracker, dp: u64) -> Result<(), String> {
        let resp = oracle.step_raw(&format!(r#"{{"machine":"SandboxLease","op":"wasmGrow","delta_pages":{dp}}}"#), Some(cov))?;
        let r_out = if self.reentry_blocked(|rg| rg.check_eval().is_err()) { "errReentryForbidden" }
        else if !self.lease_tokens.is_empty() {
            if let Some(wb) = self.wasm_buf.as_mut() { assert!(matches!(wb.wasm_grow(dp.min(u32::MAX as u64) as u32), Err(LeaseError::LeaseBusy { .. }))); }
            "errLeasesActive"
        } else if matches!(self.buf_state, BufferState::Detached | BufferState::Immutable) { "errCannotResize" }
        else if let Some(wb) = self.wasm_buf.as_mut() {
            match wb.wasm_grow(u32::try_from(dp).unwrap_or(u32::MAX)) {
                Ok(_) => { let nb = wb.byte_len() as u64; self.buf.resize(nb as usize).unwrap(); self.buf_len = nb; self.detach_epoch += 1; "okWasmGrown" }
                Err(LeaseError::WasmPageLimitExceeded | LeaseError::ByteLengthOverflow) => "errWasmPageLimit",
                Err(LeaseError::LeaseBusy { .. }) => "errLeasesActive",
                Err(e) => return Err(format!("wasm_grow: {e:?}")),
            }
        } else { return Err("wasmGrow on non-wasm state".into()); };
        if r_out != resp.outcome { return Err(format!("wasmGrow: o={} r={r_out}", resp.outcome)); }
        self.assert_parity(&resp.state)
    }
}

pub fn run_sandbox_mbt(oracle: &mut OracleClient, cov: &mut CoverageTracker, rng: &mut SplitMix64, random_steps: usize) -> Result<(), String> {
    // 1. Boundary corpus hitting ALL 21 reachable SandboxLease cells (S01..S21).
    let mut h = SandboxHarness::reset(oracle, cov, 2048, 4096, "attached", 65536, 3)?;
    h.step_alloc(oracle, cov, 1024, 0)?; // S01
    h.step_alloc(oracle, cov, 1500, 0)?; // S02
    h.step_alloc(oracle, cov, 2000, 1000)?; // S03
    h.step_alloc(oracle, cov, 3000, 0)?; // S04
    h.step_free(oracle, cov, 2000)?; // S05
    h.step_access(oracle, cov, 0x2000, 128)?; // S06
    h.step_access(oracle, cov, 0x1000, 16)?; // S07
    h.step_req_int(oracle, cov, "anyEffect")?; // S08
    h.step_req_int(oracle, cov, "noHeapWrites")?; // S08
    h.step_clear_int(oracle, cov)?; // S09
    h.step_stack_op(oracle, cov, "setReentryBits", 7)?; // S11
    h.step_stack_op(oracle, cov, "enterCall", 0)?; // S12
    h.step_alloc(oracle, cov, 16, 0)?; // S12
    h.step_wasm_grow(oracle, cov, 1)?; // S12
    h.step_stack_op(oracle, cov, "setReentryBits", 0)?; // S11
    h.step_stack_op(oracle, cov, "enterCall", 0)?; // S11
    h.step_stack_op(oracle, cov, "pushTryFrame", 0)?; // S11
    h.step_req_int(oracle, cov, "terminateOnly")?; // S08
    h.step_clear_int(oracle, cov)?; // S10
    h.step_stack_op(oracle, cov, "popTryFrame", 1)?; // S13
    h.step_stack_op(oracle, cov, "resetTermination", 0)?; // S14
    h.step_stack_op(oracle, cov, "exitCall", 0)?; // S11
    h.step_stack_op(oracle, cov, "resetTermination", 0)?; // S15
    h.step_acquire(oracle, cov, true)?; // S16
    h.step_detach(oracle, cov)?; // S19
    h.step_resize(oracle, cov, 32768)?; // S19
    h.step_wasm_grow(oracle, cov, 1)?; // S19
    h.step_release(oracle, cov)?; // S16
    h.step_wasm_grow(oracle, cov, 1)?; // S20
    h.step_wasm_grow(oracle, cov, 2)?; // S21
    h.step_resize(oracle, cov, 65536)?; // S20
    h.step_detach(oracle, cov)?; // S20
    h.step_acquire(oracle, cov, false)?; // S16 (detached)

    let mut hz = SandboxHarness::reset(oracle, cov, 1024, 2048, "attached", 0, 2)?;
    hz.step_acquire(oracle, cov, false)?; // S17 (zero-len)
    let mut hs = SandboxHarness::reset(oracle, cov, 1024, 2048, "shared", 1024, 2)?;
    hs.step_acquire(oracle, cov, true)?; // S18
    hs.step_acquire(oracle, cov, false)?; // S16
    hs.step_release(oracle, cov)?; // S16
    hs.step_detach(oracle, cov)?; // S20
    let mut hi = SandboxHarness::reset(oracle, cov, 1024, 2048, "immutable", 1024, 2)?;
    hi.step_acquire(oracle, cov, true)?; // S16
    hi.step_detach(oracle, cov)?; // S20

    // 2. Seeded random lockstep fuzzing.
    let mut rf = SandboxHarness::reset(oracle, cov, 4096, 8192, "attached", 65536, 4)?;
    for step in 0..random_steps {
        if step > 0 && step % 220 == 0 {
            let (bs, bl) = match rng.range(6) { 0 => ("shared", 1024), 1 => ("immutable", 1024), 2 => ("attached", 0), _ => ("attached", 65536) };
            rf = SandboxHarness::reset(oracle, cov, 2048, 8192, bs, bl, 4)?;
        }
        match rng.range(100) {
            0..=13 => rf.step_alloc(oracle, cov, 256 + (rng.range(24) as u64) * 256, if rng.range(3) == 0 { 1024 + (rng.range(8) as u64) * 512 } else { 0 })?,
            14..=19 => rf.step_free(oracle, cov, (1 + rng.range(16) as u64) * 256)?,
            20..=27 => rf.step_access(oracle, cov, if rng.gen_bool() { 0x2000 + rng.range(10000) as u64 } else { rng.range(0x2000) as u64 }, 1 + rng.range(512) as u64)?,
            28..=34 => rf.step_req_int(oracle, cov, ["terminateOnly", "noHeapWrites", "anyEffect"][rng.range(3)])?,
            35..=39 => rf.step_clear_int(oracle, cov)?,
            40..=45 => rf.step_stack_op(oracle, cov, "enterCall", 0)?,
            46..=51 => rf.step_stack_op(oracle, cov, "exitCall", 0)?,
            52..=56 => rf.step_stack_op(oracle, cov, "pushTryFrame", 0)?,
            57..=61 => rf.step_stack_op(oracle, cov, "popTryFrame", u8::from(rng.gen_bool()))?,
            62..=66 => rf.step_stack_op(oracle, cov, "resetTermination", 0)?,
            67..=71 => rf.step_stack_op(oracle, cov, "setReentryBits", if rng.range(3) == 0 { rng.range(8) as u8 } else { 0 })?,
            72..=79 => rf.step_acquire(oracle, cov, rng.gen_bool())?,
            80..=85 => rf.step_release(oracle, cov)?,
            86..=89 => rf.step_detach(oracle, cov)?,
            90..=94 if rf.buf_state != BufferState::Shared && rf.buf_state != BufferState::OutOfBounds => {
                rf.step_resize(oracle, cov, [0, 65536, 131072, 300000][rng.range(4)])?;
            }
            _ if rf.wasm_buf.is_some() => rf.step_wasm_grow(oracle, cov, [0, 1, 2, 5][rng.range(4)])?,
            _ => rf.step_acquire(oracle, cov, rng.gen_bool())?,
        }
    }
    Ok(())
}
