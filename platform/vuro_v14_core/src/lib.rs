// SPDX-License-Identifier: Apache-2.0
//! Vuro v1.4 general-purpose zero-GC application language core (`vuro-v14-core`).
//!
//! Combines monomorphized generics and static traits (zero vtables), tagged-union ADTs
//! with recursive `Handle<T>` indirection checks and Maranget exhaustiveness checking,
//! zero-escape lexical closure lowering, and stackless `async/await` state machines
//! wired onto `vuro-async-net-tls`.

pub mod adt_match;
pub mod async_lower;
pub mod closures;
pub mod generics;
pub mod parser;
pub mod types;

pub use adt_match::{
    discriminant_bytes, AdtDef, AdtError, AdtLayout, AdtRegistry, ConcreteVariant, MatchArm,
    MatchReport, Pattern, VariantDef, VariantKind, VariantLayout,
};
pub use async_lower::{
    lower_async_fn, AsyncFnIr, AsyncFrame, AsyncLocal, AsyncLowerError, AsyncStmt, AwaitOpKind,
    BasicBlock, BlockOp, BlockTerm, DeterministicWakeQueue, DropEntry, MachineState, PollOutcome,
    ReactorBridge, ReactorDriveReport, SavedSlot, StateKind, StateMachineIr,
};
pub use closures::{
    analyze_and_lower_closure, analyze_function_closures, CaptureMode, CaptureSpec, ClosureError,
    ClosureExpr, ClosureStmt, EnvPassMode, EnvStruct, EscapeSite, FnClosureStmt, LoweredClosure,
    StaticClosureFn, VarBinding,
};
pub use generics::{
    mangle_impl_method, mangle_symbol, substitute_method_sig, unify_types, GenericCallSite,
    GenericError, GenericFnDef, MethodSig, MonoInstance, MonoTable, StaticDispatch, TraitDef,
    TraitImpl, TraitMethodCall, TraitRegistry, MAX_MONO_DEPTH,
};
pub use parser::{check_module, parse_module, CheckedModuleV14, ParsedModuleV14};
pub use types::{
    align_up, diags_to_json, escape_json, layout_sequence, DiagSeverity, DiagV14, EffectRow,
    LayoutInfo, ScalarType, Span, Ty, TypeParam,
};

/// Structured JSON summary returned by `selftest_report` / `vuro-v14-check --selftest`.
#[derive(Debug, Clone)]
pub struct SelftestSummary {
    pub scalars_verified: usize,
    pub mono_instances: usize,
    pub adts_checked: usize,
    pub closures_lowered: usize,
    pub async_frame_size: u32,
    pub reactor_backend: String,
    pub reactor_nop_ok: bool,
    pub reactor_timer_ok: bool,
    pub adversarial_rejects: usize,
}

impl SelftestSummary {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"status\":\"ok\",\"scalars_verified\":{},\"mono_instances\":{},\"adts_checked\":{},\"closures_lowered\":{},\"async_frame_size\":{},\"reactor_backend\":\"{}\",\"reactor_nop_ok\":{},\"reactor_timer_ok\":{},\"adversarial_rejects\":{}}}",
            self.scalars_verified,
            self.mono_instances,
            self.adts_checked,
            self.closures_lowered,
            self.async_frame_size,
            escape_json(&self.reactor_backend),
            self.reactor_nop_ok,
            self.reactor_timer_ok,
            self.adversarial_rejects,
        )
    }
}

const SELFTEST_MODULE: &str = r#"
module vuro::selftest_v14;
trait Base { fn id(self: Self) -> u64 effect(pure); }
trait Left: Base { fn left(self: Self) -> u64 effect(pure); }
trait Right: Base { fn right(self: Self) -> u64 effect(pure); }
trait Join: Left + Right { fn join(self: Self) -> u64 effect(pure); }
impl Base for u64 { fn id(self: u64) -> u64 effect(pure) {} }
impl Left for u64 { fn left(self: u64) -> u64 effect(pure) {} }
impl Right for u64 { fn right(self: u64) -> u64 effect(pure) {} }
impl Join for u64 { fn join(self: u64) -> u64 effect(pure) {} }
enum Result<T, E> { Ok(T), Err(E) }
enum Node { Leaf(u64), Branch(Handle<Node>, Handle<Node>) }
fn dispatch<T: Join, U>(x: T, y: U) -> u64 effect(pure) {
    Join::id(x);
    return x;
}
fn entry(res: Result<u64, u8>, code: u8, tag: str) -> u64 effect(pure) {
    dispatch::<u64, f32>(res, code);
    let scale: u64 = 3;
    apply(|v: u64| -> u64 effect(pure) { v; scale; tag; });
    match res {
        Result::Ok(v) => v,
        Result::Err(_) => 0,
    }
    match code {
        0..=127 => 1,
        128..=255 => 2,
    }
    return scale;
}
async fn ping_reactor(seed: i64) -> i64 effect(async_io) {
    let n: i64 = await nop(41);
    let t: i64 = await timer(7, 250_000, 42);
    let s1: i64 = seed + n;
    let s2: i64 = s1 + t;
    return s2;
}
"#;

/// Executes live end-to-end verification across all Vuro v1.4 core subsystems and `NetReactor`.
pub fn selftest_report() -> Result<SelftestSummary, String> {
    let mut scalars_verified = 0usize;
    for sc in ScalarType::ALL {
        if !Ty::verify_scalar_bounds(sc, 0, 4, 64) || !Ty::verify_scalar_bounds(sc, 64, 1, 64) {
            return Err(format!("scalar bounds parity failed for {}", sc.as_str()));
        }
        scalars_verified += 1;
    }

    let checked = check_module(SELFTEST_MODULE).map_err(|d| diags_to_json(&d))?;
    let sm = checked
        .state_machines
        .iter()
        .find(|m| m.fn_name == "ping_reactor")
        .ok_or_else(|| "missing ping_reactor state machine".to_string())?;
    let mut bridge = ReactorBridge::new().map_err(|e| e.to_string())?;
    let mut frame = AsyncFrame::new(sm, &[10]);
    let report = bridge
        .drive_to_completion(sm, &mut frame, 50, 32)
        .map_err(|e| e.to_string())?;
    let nop_c = report.completions.iter().find(|c| c.user_data == 41 && c.result == 0);
    let tmr_c = report.completions.iter().find(|c| c.user_data == 42 && c.result >= 1);
    let (reactor_nop_ok, reactor_timer_ok) = (nop_c.is_some(), tmr_c.is_some());
    if let (Some(n), Some(t)) = (nop_c, tmr_c) {
        let expected = PollOutcome::Ready(10 + n.result as i64 + t.result as i64);
        if report.outcome != expected {
            return Err(format!("unexpected reactor async outcome: {:?} != {:?}", report.outcome, expected));
        }
    }
    if !reactor_nop_ok || !reactor_timer_ok {
        return Err("missing expected NetReactor nop or timer completion".to_string());
    }
    if frame.poll(sm, &mut DeterministicWakeQueue::new()) != PollOutcome::Poisoned {
        return Err("re-poll after completion did not yield Poisoned".to_string());
    }

    let neg_cases = [
        "enum R { A, B } fn f(x: R) { match x { R::A => 1, } }",
        "enum Bad { SelfVal(Bad) }",
        "fn f(s: str) -> fn() -> u64 { return || -> u64 { s; }; }",
        "async fn f(x: u64) -> u64 effect(async_io) { let r: &u64 = &x; await nop(1); return x; }",
        "trait T { fn m(self: Self) -> u64; } impl T for u64 { fn m(self: u64) -> u64 {} } impl T for u64 { fn m(self: u64) -> u64 {} }",
    ];
    let mut adversarial_rejects = 0usize;
    for case in neg_cases {
        if check_module(case).is_ok() {
            return Err(format!("negative selftest unexpectedly passed: {case}"));
        }
        adversarial_rejects += 1;
    }

    Ok(SelftestSummary {
        scalars_verified,
        mono_instances: checked.mono_table.instances.len(),
        adts_checked: checked.adts.len(),
        closures_lowered: checked.lowered_closures.len(),
        async_frame_size: sm.frame_size,
        reactor_backend: format!("{:?}", bridge.backend()),
        reactor_nop_ok,
        reactor_timer_ok,
        adversarial_rejects,
    })
}
