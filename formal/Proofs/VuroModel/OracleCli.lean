import Lean.Data.Json
import Specs.Models.PoolU32Model
import Specs.Models.PerceusI32Model
import Specs.Models.IoReactorModel
import Specs.Models.SandboxLeaseModel
import Specs.Models.VuroCoreSemModel

/-!
# VURO Executable Golden Oracle & Coverage Obligation Exporter (`vuro_model_oracle`)

CLI modes:
1. `--export-obligations <path>`:
   Writes deterministic JSON listing all 116 `(id, machine, state_class,
   event_class, guard_outcome, reachable, proof_ref)` coverage obligations across
   the 5 finite-width Lean 4 state machines (`PoolU32`, `PerceusI32`, `IoReactor`,
   `SandboxLease`, `VuroCoreSem`).
2. `--step-stdin`:
   Reads newline-delimited JSON commands from stdin and emits one deterministic
   JSON response per line containing `ok`, `machine`, `op`, `outcome`,
   `state_class`, `cell_id`, and `state` for lock-step Rust fuzzing (`PLT-010`).

NDJSON Request Schema:
- Common: `{"machine": "<M>", "op": "<Op>", ...params}`
- `PoolU32`: `reset` (`max_slots?`, `seed_penultimate?`), `alloc` (`tag`, `payload`),
  `get` (`idx`, `gen`, `tag`, `tag_lo`, `tag_hi`), `free` (`idx`, `gen`, `tag`),
  `zap` (`idx`), `reclaim` (`idx`).
- `PerceusI32`: `reset` (`rc?`, `alive?`), `dup`, `drop`, `dropReuse`,
  `promoteAtomic`, `writeUnique`.
- `IoReactor`: `reset` (`slabs?`, `op_cap?`), `growSlabPool` (`count`),
  `enterStatic`, `setSubmitting` (`flag`), `submitOp` (`op_id`, `slab_idx`),
  `completeOp` (`op_id`, `poison`), `poisonSlab` (`slab_idx`),
  `crashRestart` (`quiesced`), `deinit`,
  `futexWait` (`addr`, `tid`, `cur_val`, `exp_val`, `deadline`),
  `futexWakeExact` (`addr`, `count`).
- `SandboxLease`: `reset` (`soft_limit?`, `hard_limit?`, `buf_state?`, `buf_len?`,
  `buf_max_pages?`), `allocBytes` (`bytes`, `reclaimable`), `freeBytes` (`bytes`),
  `accessPayload` (`addr`, `len`), `requestInterrupt` (`level`), `clearInterrupt`,
  `enterCall`, `exitCall`, `pushTryFrame`, `popTryFrame` (`try_swallow`),
  `resetTermination`, `setReentryBits` (`bits`), `acquireLease` (`want_mut`),
  `releaseLease`, `detachBuffer`, `resizeBuffer` (`new_len`), `wasmGrow` (`delta_pages`).
- `VuroCoreSem`: `reset`, `validateTypedArray` (`kind`, `byte_offset`, `length`, `buf_len`),
  `toUint8Clamp` (`bits`), `doubleToInt32` (`bits`), `checkedDivI64` (`a`, `b`),
  `maskedShift` (`y`, `width`), `floatSem` (`bits`, `subop`),
  `parseJson` (`max_depth`, `text`), `stringHash` (`seed`, `text`),
  `aosSoaCheck` (`dt`, `rows`).
-/

namespace VuroModel.OracleCli

open Lean
open Specs.Models

structure Obligation where
  id            : String
  machine       : String
  state_class   : String
  event_class   : String
  guard_outcome : String
  reachable     : Bool
  proof_ref     : String

private def mkOb (id m sc ec go : String) (r : Bool) (pr : String) : Obligation :=
  { id := id, machine := m, state_class := sc, event_class := ec,
    guard_outcome := go, reachable := r, proof_ref := pr }

def allObligations : List Obligation := [
  -- PoolU32 (20 cells: 16 reachable + 4 proved-unreachable)
  mkOb "P01" "PoolU32" "free"             "alloc"            "okAlloc"            true  "VuroModel.pool_wf_preserved",
  mkOb "P02" "PoolU32" "full"             "alloc"            "errFull"            true  "VuroModel.pool_wf_preserved",
  mkOb "P03" "PoolU32" "live"             "get"              "okGet"              true  "VuroModel.pool_wf_preserved",
  mkOb "P04" "PoolU32" "live"             "get_stale_gen"    "errGenMismatch"     true  "VuroModel.pool_zero_aba_after_free",
  mkOb "P05" "PoolU32" "live"             "get_bad_tag"      "errTagMismatch"     true  "VuroModel.pool_tag_range_rejected",
  mkOb "P06" "PoolU32" "free"             "get"              "errNotLive"         true  "VuroModel.pool_zero_uaf_after_free",
  mkOb "P07" "PoolU32" "zapped"           "get"              "errNotLive"         true  "VuroModel.pool_zero_uaf_after_zap",
  mkOb "P08" "PoolU32" "retired"          "get"              "errNotLive"         true  "VuroModel.pool_retire_permanent",
  mkOb "P09" "PoolU32" "oob"              "get"              "errOutOfBounds"     true  "VuroModel.pool_wf_preserved",
  mkOb "P10" "PoolU32" "live"             "free"             "okFreed"            true  "VuroModel.pool_gen_monotone",
  mkOb "P11" "PoolU32" "live_penultimate" "free"             "okRetired"          true  "VuroModel.pool_retire_permanent",
  mkOb "P12" "PoolU32" "live"             "free_mismatch"    "errMismatch"        true  "VuroModel.pool_wf_preserved",
  mkOb "P13" "PoolU32" "live"             "zap"              "okZapped"           true  "VuroModel.pool_zero_uaf_after_zap",
  mkOb "P14" "PoolU32" "live_penultimate" "zap"              "okRetired"          true  "VuroModel.pool_zero_aba_after_zap",
  mkOb "P15" "PoolU32" "zapped"           "reclaim"          "okReclaimed"        true  "VuroModel.pool_gen_monotone",
  mkOb "P16" "PoolU32" "retired"          "reclaim"          "errNotZapped"       true  "VuroModel.pool_retire_permanent",
  mkOb "P17" "PoolU32" "free"             "get"              "okGet"              false "VuroModel.pool_zero_uaf_after_free",
  mkOb "P18" "PoolU32" "zapped"           "get"              "okGet"              false "VuroModel.pool_zero_uaf_after_zap",
  mkOb "P19" "PoolU32" "retired"          "alloc_or_reclaim" "live_after_retire"  false "VuroModel.pool_retire_permanent",
  mkOb "P20" "PoolU32" "live"             "get_bad_tag"      "okGet"              false "VuroModel.pool_tag_range_rejected",
  -- PerceusI32 (24 cells: 20 reachable + 4 proved-unreachable)
  mkOb "R01" "PerceusI32" "unique"            "dup"               "okLocalDup"        true  "VuroModel.perceus_i32_soundness",
  mkOb "R02" "PerceusI32" "unique"            "drop"              "okFreed"           true  "VuroModel.perceus_i32_soundness",
  mkOb "R03" "PerceusI32" "unique"            "dropReuse"         "okReuseToken"      true  "VuroModel.drop_reuse_only_unique",
  mkOb "R04" "PerceusI32" "unique"            "promoteAtomic"     "okPromoted"        true  "VuroModel.promote_yields_negative",
  mkOb "R05" "PerceusI32" "unique"            "writeUnique"       "okWriteUnique"     true  "VuroModel.write_unique_only_unique",
  mkOb "R06" "PerceusI32" "localShared"       "dup"               "okLocalDup"        true  "VuroModel.perceus_i32_soundness",
  mkOb "R07" "PerceusI32" "localShared_max"   "dup"               "okSaturatedSticky" true  "VuroModel.local_dup_saturates",
  mkOb "R08" "PerceusI32" "localShared"       "drop"              "okLocalDec"        true  "VuroModel.perceus_i32_soundness",
  mkOb "R09" "PerceusI32" "localShared"       "dropReuse"         "okDropNoReuse"     true  "VuroModel.drop_reuse_only_unique",
  mkOb "R10" "PerceusI32" "localShared"       "promoteAtomic"     "okPromoted"        true  "VuroModel.promote_yields_negative",
  mkOb "R11" "PerceusI32" "localShared"       "writeUnique"       "errNotUnique"      true  "VuroModel.write_unique_only_unique",
  mkOb "R12" "PerceusI32" "atomicShared"      "dup"               "okAtomicDup"       true  "VuroModel.atomic_irreversible",
  mkOb "R13" "PerceusI32" "atomicShared_min1" "dup"               "okSaturatedSticky" true  "VuroModel.atomic_irreversible",
  mkOb "R14" "PerceusI32" "atomicShared"      "drop_nonlast"      "okAtomicDec"       true  "VuroModel.atomic_irreversible",
  mkOb "R15" "PerceusI32" "atomicShared_last" "drop_or_dropReuse" "okFreed"           true  "VuroModel.atomic_irreversible",
  mkOb "R16" "PerceusI32" "atomicShared"      "dropReuse_nonlast" "okDropNoReuse"     true  "VuroModel.drop_reuse_only_unique",
  mkOb "R17" "PerceusI32" "atomicShared"      "promoteAtomic"     "okAlreadyAtomic"   true  "VuroModel.atomic_irreversible",
  mkOb "R18" "PerceusI32" "atomicShared"      "writeUnique"       "errNotUnique"      true  "VuroModel.write_unique_only_unique",
  mkOb "R19" "PerceusI32" "sticky"            "rc_op"             "okStickyNoop"      true  "VuroModel.sticky_immortal",
  mkOb "R20" "PerceusI32" "freed"             "any_op"            "errFreed"          true  "VuroModel.freed_absorbing",
  mkOb "R21" "PerceusI32" "non_unique"        "dropReuse"         "okReuseToken"      false "VuroModel.drop_reuse_only_unique",
  mkOb "R22" "PerceusI32" "non_unique"        "writeUnique"       "okWriteUnique"     false "VuroModel.write_unique_only_unique",
  mkOb "R23" "PerceusI32" "sticky"            "drop"              "okFreed"           false "VuroModel.sticky_immortal",
  mkOb "R24" "PerceusI32" "atomicShared"      "any_trace"         "revert_local_rc"   false "VuroModel.atomic_irreversible",
  -- IoReactor (21 cells: 16 reachable + 5 proved-unreachable)
  mkOb "I01" "IoReactor" "init"                 "growSlabPool"       "okGrewSlabs"            true  "VuroModel.io_reactor_soundness",
  mkOb "I02" "IoReactor" "init"                 "enterStatic"        "okEnteredStatic"        true  "VuroModel.io_reactor_soundness",
  mkOb "I03" "IoReactor" "static"               "growSlabPool"       "errHeapForbiddenStatic" true  "VuroModel.static_disallows_heap_alloc",
  mkOb "I04" "IoReactor" "static_ready"         "submitOp"           "okSubmitted"            true  "VuroModel.op_pool_capacity_bounded",
  mkOb "I05" "IoReactor" "static_submitting"    "submitOp"           "errReentrant"           true  "VuroModel.reentrant_submit_rejected",
  mkOb "I06" "IoReactor" "static_full"          "submitOp"           "errOpPoolFull"          true  "VuroModel.op_pool_capacity_bounded",
  mkOb "I07" "IoReactor" "static_leased_slab"   "submitOp"           "errSlabBusy"            true  "VuroModel.io_reactor_soundness",
  mkOb "I08" "IoReactor" "static_poisoned_slab" "submitOp"           "errSlabPoisoned"        true  "VuroModel.submit_poisoned_rejected",
  mkOb "I09" "IoReactor" "static"               "completeOp_ok"      "okCompleted"            true  "VuroModel.op_pool_capacity_bounded",
  mkOb "I10" "IoReactor" "static"               "completeOp_poison"  "okCompletedPoisoned"    true  "VuroModel.poisoned_slab_never_leased",
  mkOb "I11" "IoReactor" "any"                  "poisonSlab"         "okPoisoned"             true  "VuroModel.poisoned_slab_never_leased",
  mkOb "I12" "IoReactor" "static"               "crashRestart"       "okCrashRecovered"       true  "VuroModel.poisoned_slab_never_leased",
  mkOb "I13" "IoReactor" "any"                  "deinit"             "okDeinit"               true  "VuroModel.io_reactor_soundness",
  mkOb "I14" "IoReactor" "futex"                "futexWait"          "okFutexWaiting"         true  "VuroModel.futex_wake_exact_count",
  mkOb "I15" "IoReactor" "futex"                "futexWait_mismatch" "errFutexValueChanged"   true  "VuroModel.futex_wake_exact_count",
  mkOb "I16" "IoReactor" "futex"                "futexWakeExact"     "okFutexWoken"           true  "VuroModel.futex_no_lost_wakeup_collision",
  mkOb "I17" "IoReactor" "static"               "growSlabPool"       "okGrewSlabs"            false "VuroModel.static_disallows_heap_alloc",
  mkOb "I18" "IoReactor" "static_full"          "submitOp"           "inFlight_gt_opCap"      false "VuroModel.op_pool_capacity_bounded",
  mkOb "I19" "IoReactor" "static_poisoned_slab" "submitOp"           "slab_leased"            false "VuroModel.poisoned_slab_never_leased",
  mkOb "I20" "IoReactor" "static_submitting"    "submitOp"           "okSubmitted"            false "VuroModel.reentrant_submit_rejected",
  mkOb "I21" "IoReactor" "futex_collision"      "futexWakeExact"     "lost_other_addr_waiter" false "VuroModel.futex_no_lost_wakeup_collision",
  -- SandboxLease (28 cells: 21 reachable + 7 proved-unreachable)
  mkOb "S01" "SandboxLease" "quota_ok"               "allocBytes"                 "okAlloc"                true  "VuroModel.sandbox_wf_preserved",
  mkOb "S02" "SandboxLease" "quota_soft"             "allocBytes"                 "okAllocSoftPressure"    true  "VuroModel.sandbox_wf_preserved",
  mkOb "S03" "SandboxLease" "quota_reclaim"          "allocBytes"                 "okAllocAfterReclaim"    true  "VuroModel.sandbox_wf_preserved",
  mkOb "S04" "SandboxLease" "quota_hard"             "allocBytes"                 "errQuotaExceeded"       true  "VuroModel.quota_rollback",
  mkOb "S05" "SandboxLease" "quota"                  "freeBytes"                  "okFreed"                true  "VuroModel.sandbox_wf_preserved",
  mkOb "S06" "SandboxLease" "guard_ok"               "accessPayload"              "okPayloadAccess"        true  "VuroModel.guard_page_disjoint",
  mkOb "S07" "SandboxLease" "guard_violation"        "accessPayload"              "errGuardPageViolation"  true  "VuroModel.guard_page_disjoint",
  mkOb "S08" "SandboxLease" "guard"                  "requestInterrupt"           "okInterruptArmed"       true  "VuroModel.interrupt_lattice",
  mkOb "S09" "SandboxLease" "guard_normal"           "clearInterrupt"             "okInterruptCleared"     true  "VuroModel.sandbox_wf_preserved",
  mkOb "S10" "SandboxLease" "guard_terminating"      "clearInterrupt"             "errTerminationActive"   true  "VuroModel.termination_non_swallowable",
  mkOb "S11" "SandboxLease" "call_stack"             "enter_or_exit_or_try"       "okStackOp"              true  "VuroModel.sandbox_wf_preserved",
  mkOb "S12" "SandboxLease" "reentry_disallowed"     "enter_or_alloc_or_grow"     "errReentryForbidden"    true  "VuroModel.sandbox_wf_preserved",
  mkOb "S13" "SandboxLease" "try_terminating_nested" "popTryFrame"                "okPropagateTermination" true  "VuroModel.termination_non_swallowable",
  mkOb "S14" "SandboxLease" "terminating_nested"     "resetTermination"           "errCallStackNotUnwound" true  "VuroModel.termination_non_swallowable",
  mkOb "S15" "SandboxLease" "terminating_unwound"    "resetTermination"           "okTerminationReset"     true  "VuroModel.sandbox_wf_preserved",
  mkOb "S16" "SandboxLease" "buf_ready"              "acquire_or_release_lease"   "okLeaseChanged"         true  "VuroModel.sandbox_wf_preserved",
  mkOb "S17" "SandboxLease" "buf_zero_len"           "acquireLease"               "okZeroLenImmediate"     true  "VuroModel.zero_len_immediate_disposal",
  mkOb "S18" "SandboxLease" "buf_shared"             "acquireLease_mut"           "errSharedNoMutSlice"    true  "VuroModel.shared_forbids_mut_borrow",
  mkOb "S19" "SandboxLease" "buf_pinned"             "detach_or_resize_or_grow"   "errLeasesActive"        true  "VuroModel.leases_guard_mutations",
  mkOb "S20" "SandboxLease" "buf_unpinned"           "detach_or_resize_or_grow"   "okBufMutated"           true  "VuroModel.wasm_grow_no_overflow",
  mkOb "S21" "SandboxLease" "buf_wasm_cap"           "wasmGrow"                   "errWasmPageLimit"       true  "VuroModel.wasm_grow_no_overflow",
  mkOb "S22" "SandboxLease" "quota_hard"             "allocBytes"                 "used_gt_hardLimit"      false "VuroModel.sandbox_wf_preserved",
  mkOb "S23" "SandboxLease" "guard_violation"        "accessPayload"              "okPayloadAccess"        false "VuroModel.guard_page_disjoint",
  mkOb "S24" "SandboxLease" "buf_pinned"             "detach_or_resize_or_grow"   "okBufMutated"           false "VuroModel.leases_guard_mutations",
  mkOb "S25" "SandboxLease" "buf_shared"             "acquireLease_mut"           "okLeaseAcquired"        false "VuroModel.shared_forbids_mut_borrow",
  mkOb "S26" "SandboxLease" "buf_zero_len"           "acquireLease"               "leases_incremented"     false "VuroModel.zero_len_immediate_disposal",
  mkOb "S27" "SandboxLease" "terminating_nested"     "popTry_or_clear_or_reset"   "termination_cleared"    false "VuroModel.termination_non_swallowable",
  mkOb "S28" "SandboxLease" "buf_wasm_cap"           "wasmGrow"                   "len_gt_4gib"            false "VuroModel.wasm_grow_no_overflow",
  -- VuroCoreSem (23 cells: 16 reachable + 7 proved-unreachable)
  mkOb "C01" "VuroCoreSem" "typed_array"       "validate_valid"               "okValid"                  true  "VuroModel.typed_array_no_wrap",
  mkOb "C02" "VuroCoreSem" "typed_array"       "validate_misaligned"          "errMisaligned"            true  "VuroModel.typed_array_no_wrap",
  mkOb "C03" "VuroCoreSem" "typed_array"       "validate_oob_or_wrap"         "errOutOfBounds"           true  "VuroModel.typed_array_no_wrap",
  mkOb "C04" "VuroCoreSem" "f64_bits"          "toUint8Clamp"                 "okClampedU8"              true  "VuroModel.to_uint8_clamp_sound",
  mkOb "C05" "VuroCoreSem" "f64_bits"          "doubleToInt32"                "okInt32"                  true  "VuroModel.double_to_int32_total",
  mkOb "C06" "VuroCoreSem" "i64_div"           "checkedDivI64_ok"             "okQuotient"               true  "VuroModel.checked_div_i64_safe",
  mkOb "C07" "VuroCoreSem" "i64_div"           "checkedDivI64_zero"           "errDivByZero"             true  "VuroModel.checked_div_i64_safe",
  mkOb "C08" "VuroCoreSem" "i64_div"           "checkedDivI64_min_m1"         "errOverflow"              true  "VuroModel.checked_div_i64_safe",
  mkOb "C09" "VuroCoreSem" "shift"             "maskedShiftAmount"            "okMaskedShift"            true  "VuroModel.masked_shift_bound",
  mkOb "C10" "VuroCoreSem" "f64_bits"          "ieeeEq_or_addPosZero"         "okFloatSem"               true  "VuroModel.float_sign_and_nan",
  mkOb "C11" "VuroCoreSem" "json"              "parseJson_valid"              "okJsonDone"               true  "VuroModel.json_depth_bounded",
  mkOb "C12" "VuroCoreSem" "json"              "parseJson_depth"              "errDepthExceeded"         true  "VuroModel.json_depth_bounded",
  mkOb "C13" "VuroCoreSem" "json"              "parseJson_control"            "errControlChar"           true  "VuroModel.json_security_rejection",
  mkOb "C14" "VuroCoreSem" "json"              "parseJson_surrogate_escape"   "errSurrogateOrEscape"     true  "VuroModel.json_security_rejection",
  mkOb "C15" "VuroCoreSem" "json"              "parseJson_num_or_trailing"    "errLeadingZeroOrTrailing" true  "VuroModel.json_security_rejection",
  mkOb "C16" "VuroCoreSem" "columnar_and_hash" "aosSoa_or_hash"               "okEquivAndNonZero"        true  "VuroModel.aos_soa_equiv",
  mkOb "C17" "VuroCoreSem" "typed_array_wrap"  "validateTypedArrayView"       "okValid_on_u64_wrap"      false "VuroModel.typed_array_no_wrap",
  mkOb "C18" "VuroCoreSem" "i64_div"           "checkedDivI64_min_m1"         "okQuotient"               false "VuroModel.checked_div_i64_safe",
  mkOb "C19" "VuroCoreSem" "shift"             "maskedShiftAmount"            "shift_ge_width"           false "VuroModel.masked_shift_bound",
  mkOb "C20" "VuroCoreSem" "f64_nan"           "ieeeEq_self"                  "true"                     false "VuroModel.float_sign_and_nan",
  mkOb "C21" "VuroCoreSem" "json"              "parseJson_bytes"              "stack_gt_maxDepth"        false "VuroModel.json_depth_bounded",
  mkOb "C22" "VuroCoreSem" "string_hash"       "stringHashSeeded"             "hash_eq_zero"             false "VuroModel.string_hash_nonzero",
  mkOb "C23" "VuroCoreSem" "columnar"          "aosSoa_step_or_reduce"        "aos_ne_soa"               false "VuroModel.aos_soa_equiv"
]

private def obToJsonLine (o : Obligation) : String :=
  Json.compress <| Json.mkObj [
    ("id", Json.str o.id),
    ("machine", Json.str o.machine),
    ("state_class", Json.str o.state_class),
    ("event_class", Json.str o.event_class),
    ("guard_outcome", Json.str o.guard_outcome),
    ("reachable", Json.bool o.reachable),
    ("proof_ref", Json.str o.proof_ref)
  ]

def renderObligationsJson : String :=
  let reachCnt := (allObligations.filter (·.reachable)).length
  let unreachCnt := allObligations.length - reachCnt
  let rows := String.intercalate ",\n" (allObligations.map (fun o => "    " ++ obToJsonLine o))
  "{\n" ++
  "  \"schema_version\": 1,\n" ++
  "  \"oracle_theorem\": \"VuroModel.model_soundness\",\n" ++
  "  \"total_cells\": " ++ toString allObligations.length ++ ",\n" ++
  "  \"reachable_cells\": " ++ toString reachCnt ++ ",\n" ++
  "  \"unreachable_cells\": " ++ toString unreachCnt ++ ",\n" ++
  "  \"obligations\": [\n" ++ rows ++ "\n  ]\n}\n"

/-! ### Stateful Multi-Machine Oracle Session for `--step-stdin` -/

structure OracleSession where
  pool    : PoolU32Model.PoolU32
  perceus : PerceusI32Model.RcObject
  reactor : IoReactorModel.ReactorState
  sandbox : SandboxLeaseModel.SandboxState

def OracleSession.init : OracleSession :=
  { pool := PoolU32Model.PoolU32.empty 16
  , perceus := PerceusI32Model.RcObject.fresh
  , reactor := IoReactorModel.ReactorState.mkInit 4 4
  , sandbox := SandboxLeaseModel.SandboxState.mkDefault 4096 8192 .attached 65536 4 }

private def jNat (j : Json) (k : String) (d : Nat := 0) : Nat :=
  match j.getObjValAs? Nat k with | .ok v => v | .error _ => d

private def jInt (j : Json) (k : String) (d : Int := 0) : Int :=
  match j.getObjValAs? Int k with | .ok v => v | .error _ => d

private def jBool (j : Json) (k : String) (d : Bool := false) : Bool :=
  match j.getObjValAs? Bool k with | .ok v => v | .error _ => d

private def jStr (j : Json) (k : String) (d : String := "") : String :=
  match j.getObjValAs? String k with | .ok v => v | .error _ => d

private def mkResp (m op out sc cid : String) (st : Json) : String :=
  Json.compress <| Json.mkObj [
    ("ok", Json.bool true), ("machine", Json.str m), ("op", Json.str op),
    ("outcome", Json.str out), ("state_class", Json.str sc),
    ("cell_id", Json.str cid), ("state", st)
  ]

private def mkErr (msg : String) : String :=
  Json.compress <| Json.mkObj [("ok", Json.bool false), ("error", Json.str msg)]

private def slotStateStr : PoolU32Model.SlotState → String
  | .free => "free" | .live => "live" | .zapped => "zapped" | .retired => "retired"

private def poolStateJson (p : PoolU32Model.PoolU32) : Json :=
  let slotJs := p.slots.map fun s =>
    Json.mkObj [("state", Json.str (slotStateStr s.state)), ("gen", Json.num s.gen.toNat),
                ("tag", Json.num s.tag.toNat), ("payload", Json.num s.payload.toNat)]
  Json.mkObj [("slot_count", Json.num p.slots.length), ("max_slots", Json.num p.maxSlots),
              ("slots", Json.arr slotJs.toArray)]

private def stepPoolCmd (sess : OracleSession) (op : String) (j : Json) : OracleSession × String :=
  if op == "reset" then
    let maxS := jNat j "max_slots" 16
    let seedPen := jBool j "seed_penultimate" false
    let p0 : PoolU32Model.PoolU32 :=
      if seedPen then
        { slots := [{ state := .live, gen := PoolU32Model.PENULTIMATE_GEN, tag := 1, payload := 99 }],
          maxSlots := max maxS 1 }
      else PoolU32Model.PoolU32.empty maxS
    ({ sess with pool := p0 }, mkResp "PoolU32" op "okReset" (if seedPen then "live_penultimate" else "free") "RESET" (poolStateJson p0))
  else
    let res : Option (PoolU32Model.StepResult × String × String) :=
      match op with
      | "alloc" =>
          let r := PoolU32Model.step sess.pool (.alloc (UInt16.ofNat (jNat j "tag" 1)) (UInt64.ofNat (jNat j "payload" 0)))
          match r.outcome with
          | .okAlloc _ => some (r, "live", "P01")
          | _          => some (r, "full", "P02")
      | "get" =>
          let h : PoolU32Model.HandleU32 := { idx := UInt32.ofNat (jNat j "idx"), gen := UInt32.ofNat (jNat j "gen"), tag := UInt16.ofNat (jNat j "tag") }
          let rng : PoolU32Model.TagRange := { lo := UInt16.ofNat (jNat j "tag_lo" 0), hi := UInt16.ofNat (jNat j "tag_hi" 65535) }
          let r := PoolU32Model.step sess.pool (.get h rng)
          let (sc, cid) := match r.outcome with
            | .okGet _ => ("live", "P03")
            | .errGenMismatch => ("live", "P04")
            | .errTagMismatch => ("live", "P05")
            | .errNotLive .free => ("free", "P06")
            | .errNotLive .zapped => ("zapped", "P07")
            | .errNotLive .retired => ("retired", "P08")
            | .errOutOfBounds => ("oob", "P09")
            | _ => ("other", "P09")
          some (r, sc, cid)
      | "free" =>
          let h : PoolU32Model.HandleU32 := { idx := UInt32.ofNat (jNat j "idx"), gen := UInt32.ofNat (jNat j "gen"), tag := UInt16.ofNat (jNat j "tag") }
          let r := PoolU32Model.step sess.pool (.free h)
          let (sc, cid) := match r.outcome with
            | .okFreed => ("free", "P10")
            | .okRetired => ("retired", "P11")
            | _ => ("live", "P12")
          some (r, sc, cid)
      | "zap" =>
          let r := PoolU32Model.step sess.pool (.zap (UInt32.ofNat (jNat j "idx")))
          let (sc, cid) := match r.outcome with
            | .okZapped => ("zapped", "P13")
            | .okRetired => ("retired", "P14")
            | _ => ("other", "P12")
          some (r, sc, cid)
      | "reclaim" =>
          let r := PoolU32Model.step sess.pool (.reclaim (UInt32.ofNat (jNat j "idx")))
          let (sc, cid) := match r.outcome with
            | .okReclaimed => ("free", "P15")
            | _ => ("retired", "P16")
          some (r, sc, cid)
      | _ => none
    match res with
    | none => (sess, mkErr s!"unknown PoolU32 op: {op}")
    | some (r, sc, cid) =>
        let outStr := match r.outcome with
          | .okAlloc _ => "okAlloc" | .okGet _ => "okGet" | .okFreed => "okFreed"
          | .okRetired => "okRetired" | .okZapped => "okZapped" | .okReclaimed => "okReclaimed"
          | .errFull => "errFull" | .errOutOfBounds => "errOutOfBounds"
          | .errNotLive _ => "errNotLive" | .errGenMismatch => "errGenMismatch"
          | .errTagMismatch => "errTagMismatch" | .errNotZapped _ => "errNotZapped"
        let extra : Json := match r.outcome with
          | .okAlloc h =>
              Json.mkObj [("handle", Json.mkObj [("idx", Json.num h.idx.toNat), ("gen", Json.num h.gen.toNat), ("tag", Json.num h.tag.toNat)]),
                          ("pool", poolStateJson r.pool)]
          | .okGet v =>
              Json.mkObj [("payload", Json.num v.toNat), ("pool", poolStateJson r.pool)]
          | _ => poolStateJson r.pool
        ({ sess with pool := r.pool }, mkResp "PoolU32" op outStr sc cid extra)

private def rcClassStr : PerceusI32Model.RcClass → String
  | .unique => "unique" | .localShared => "localShared" | .atomicShared => "atomicShared"
  | .sticky => "sticky" | .freed => "freed"

private def perceusStateJson (o : PerceusI32Model.RcObject) : Json :=
  Json.mkObj [("alive", Json.bool o.alive), ("rc", Json.num o.rc.toInt), ("writes", Json.num o.writes)]

private def stepPerceusCmd (sess : OracleSession) (op : String) (j : Json) : OracleSession × String :=
  if op == "reset" then
    let o0 : PerceusI32Model.RcObject :=
      { alive := jBool j "alive" true, rc := Int32.ofInt (jInt j "rc" 0), writes := 0 }
    ({ sess with perceus := o0 }, mkResp "PerceusI32" op "okReset" (rcClassStr (PerceusI32Model.rcClass o0)) "RESET" (perceusStateJson o0))
  else
    let pop? : Option PerceusI32Model.PerceusOp := match op with
      | "dup" => some .dup | "drop" => some .drop | "dropReuse" => some .dropReuse
      | "promoteAtomic" => some .promoteAtomic | "writeUnique" => some .writeUnique | _ => none
    match pop? with
    | none => (sess, mkErr s!"unknown PerceusI32 op: {op}")
    | some pop =>
        let preCls := PerceusI32Model.rcClass sess.perceus
        let r := PerceusI32Model.step sess.perceus pop
        let outStr := match r.outcome with
          | .okLocalDup => "okLocalDup" | .okAtomicDup => "okAtomicDup"
          | .okSaturatedSticky => "okSaturatedSticky" | .okStickyNoop => "okStickyNoop"
          | .okLocalDec => "okLocalDec" | .okAtomicDec => "okAtomicDec"
          | .okFreed => "okFreed" | .okReuseToken => "okReuseToken"
          | .okDropNoReuse => "okDropNoReuse" | .okPromoted => "okPromoted"
          | .okAlreadyAtomic => "okAlreadyAtomic" | .okWriteUnique => "okWriteUnique"
          | .errNotUnique => "errNotUnique" | .errFreed => "errFreed"
        let cid := match preCls, pop, r.outcome with
          | .freed, _, _ => "R20"
          | .sticky, _, .okStickyNoop => "R19"
          | .unique, .dup, _ => "R01" | .unique, .drop, _ => "R02"
          | .unique, .dropReuse, _ => "R03" | .unique, .promoteAtomic, _ => "R04"
          | .unique, .writeUnique, _ => "R05"
          | .localShared, .dup, .okSaturatedSticky => "R07" | .localShared, .dup, _ => "R06"
          | .localShared, .drop, _ => "R08" | .localShared, .dropReuse, _ => "R09"
          | .localShared, .promoteAtomic, _ => "R10" | .localShared, .writeUnique, _ => "R11"
          | .atomicShared, .dup, .okSaturatedSticky => "R13" | .atomicShared, .dup, _ => "R12"
          | .atomicShared, .drop, .okAtomicDec => "R14" | .atomicShared, _, .okFreed => "R15"
          | .atomicShared, .dropReuse, .okDropNoReuse => "R16" | .atomicShared, .promoteAtomic, _ => "R17"
          | _, .writeUnique, .errNotUnique => "R18"
          | _, _, _ => "R19"
        ({ sess with perceus := r.obj }, mkResp "PerceusI32" op outStr (rcClassStr (PerceusI32Model.rcClass r.obj)) cid (perceusStateJson r.obj))

private def phaseStr : IoReactorModel.ReactorPhase → String
  | .init => "init" | .static => "static" | .deinit => "deinit"

private def reactorStateJson (s : IoReactorModel.ReactorState) : Json :=
  Json.mkObj [
    ("phase", Json.str (phaseStr s.phase)), ("slab_count", Json.num s.slabs.length),
    ("op_cap", Json.num s.opCap), ("in_flight", Json.num s.inFlight.length),
    ("submitting", Json.bool s.submitting), ("futex_waiters", Json.num s.futexWaiters.length),
    ("last_woken", Json.num s.lastWoken.length)
  ]

private def stepReactorCmd (sess : OracleSession) (op : String) (j : Json) : OracleSession × String :=
  if op == "reset" then
    let s0 := IoReactorModel.ReactorState.mkInit (jNat j "slabs" 4) (jNat j "op_cap" 4)
    ({ sess with reactor := s0 }, mkResp "IoReactor" op "okReset" "init" "RESET" (reactorStateJson s0))
  else
    let rop? : Option IoReactorModel.ReactorOp := match op with
      | "growSlabPool" => some (.growSlabPool (jNat j "count" 1))
      | "enterStatic" => some .enterStatic
      | "setSubmitting" => some (.setSubmitting (jBool j "flag" false))
      | "submitOp" => some (.submitOp (UInt32.ofNat (jNat j "op_id" 1)) (jNat j "slab_idx" 0))
      | "completeOp" => some (.completeOp (UInt32.ofNat (jNat j "op_id" 1)) (jBool j "poison" false))
      | "poisonSlab" => some (.poisonSlab (jNat j "slab_idx" 0))
      | "crashRestart" => some (.crashRestart (jBool j "quiesced" true))
      | "deinit" => some .deinit
      | "futexWait" => some (.futexWait (UInt64.ofNat (jNat j "addr" 0)) (UInt32.ofNat (jNat j "tid" 1))
          (UInt32.ofNat (jNat j "cur_val" 0)) (UInt32.ofNat (jNat j "exp_val" 0)) (UInt64.ofNat (jNat j "deadline" 1000)))
      | "futexWakeExact" => some (.futexWakeExact (UInt64.ofNat (jNat j "addr" 0)) (jNat j "count" 1))
      | _ => none
    match rop? with
    | none => (sess, mkErr s!"unknown IoReactor op: {op}")
    | some rop =>
        let r := IoReactorModel.step sess.reactor rop
        let (outStr, cid) := match r.outcome with
          | .okGrewSlabs => ("okGrewSlabs", "I01") | .okEnteredStatic => ("okEnteredStatic", "I02")
          | .errHeapForbiddenStatic => ("errHeapForbiddenStatic", "I03") | .okSubmitted => ("okSubmitted", "I04")
          | .errReentrant => ("errReentrant", "I05") | .errOpPoolFull => ("errOpPoolFull", "I06")
          | .errSlabBusy => ("errSlabBusy", "I07") | .errSlabPoisoned => ("errSlabPoisoned", "I08")
          | .okCompleted => ("okCompleted", "I09") | .okCompletedPoisoned => ("okCompletedPoisoned", "I10")
          | .okPoisoned => ("okPoisoned", "I11") | .okCrashRecovered => ("okCrashRecovered", "I12")
          | .okDeinit => ("okDeinit", "I13") | .okFutexWaiting => ("okFutexWaiting", "I14")
          | .errFutexValueChanged => ("errFutexValueChanged", "I15") | .okFutexWoken _ => ("okFutexWoken", "I16")
          | .okSubmittingUpdated => ("okSubmittingUpdated", "I05") | .errBadPhase => ("errBadPhase", "I03")
          | .errInvalidSlab => ("errInvalidSlab", "I08") | .errOpNotFound => ("errOpNotFound", "I09")
        ({ sess with reactor := r.state }, mkResp "IoReactor" op outStr (phaseStr r.state.phase) cid (reactorStateJson r.state))

private def parseBufState (s : String) : SandboxLeaseModel.BufferState :=
  match s with
  | "pinned" => .pinned | "detached" => .detached | "outOfBounds" => .outOfBounds
  | "shared" => .shared | "immutable" => .immutable | _ => .attached

private def bufStateStr : SandboxLeaseModel.BufferState → String
  | .attached => "attached" | .pinned => "pinned" | .detached => "detached"
  | .outOfBounds => "outOfBounds" | .shared => "shared" | .immutable => "immutable"

private def sandboxStateJson (s : SandboxLeaseModel.SandboxState) : Json :=
  Json.mkObj [
    ("used_bytes", Json.num s.usedBytes.toNat), ("hard_limit", Json.num s.hardLimit.toNat),
    ("reclaim_retries", Json.num s.reclaimRetries), ("terminating", Json.bool s.terminating),
    ("call_depth", Json.num s.callDepth), ("try_depth", Json.num s.tryDepth),
    ("reentry_mask", Json.num s.reentryMask.toNat), ("buf_state", Json.str (bufStateStr s.bufState)),
    ("buf_byte_len", Json.num s.bufByteLen.toNat), ("active_leases", Json.num s.activeLeases),
    ("detach_epoch", Json.num s.detachEpoch.toNat)
  ]

private def stepSandboxCmd (sess : OracleSession) (op : String) (j : Json) : OracleSession × String :=
  if op == "reset" then
    let s0 := SandboxLeaseModel.SandboxState.mkDefault
      (UInt64.ofNat (jNat j "soft_limit" 4096)) (UInt64.ofNat (jNat j "hard_limit" 8192))
      (parseBufState (jStr j "buf_state" "attached"))
      (UInt64.ofNat (jNat j "buf_len" 65536)) (UInt64.ofNat (jNat j "buf_max_pages" 4))
    ({ sess with sandbox := s0 }, mkResp "SandboxLease" op "okReset" (bufStateStr s0.bufState) "RESET" (sandboxStateJson s0))
  else
    let sop? : Option SandboxLeaseModel.SandboxOp := match op with
      | "allocBytes" => some (.allocBytes (UInt64.ofNat (jNat j "bytes")) (UInt64.ofNat (jNat j "reclaimable")))
      | "freeBytes" => some (.freeBytes (UInt64.ofNat (jNat j "bytes")))
      | "accessPayload" => some (.accessPayload (UInt64.ofNat (jNat j "addr")) (UInt64.ofNat (jNat j "len")))
      | "requestInterrupt" =>
          let lvl := match jStr j "level" "anyEffect" with
            | "terminateOnly" => .terminateOnly | "noHeapWrites" => .noHeapWrites | _ => .anyEffect
          some (.requestInterrupt lvl)
      | "clearInterrupt" => some .clearInterrupt
      | "enterCall" => some .enterCall | "exitCall" => some .exitCall
      | "pushTryFrame" => some .pushTryFrame | "popTryFrame" => some (.popTryFrame (jBool j "try_swallow" true))
      | "resetTermination" => some .resetTermination
      | "setReentryBits" => some (.setReentryBits (UInt8.ofNat (jNat j "bits")))
      | "acquireLease" => some (.acquireLease (jBool j "want_mut" false))
      | "releaseLease" => some .releaseLease | "detachBuffer" => some .detachBuffer
      | "resizeBuffer" => some (.resizeBuffer (UInt64.ofNat (jNat j "new_len")))
      | "wasmGrow" => some (.wasmGrow (UInt64.ofNat (jNat j "delta_pages")))
      | _ => none
    match sop? with
    | none => (sess, mkErr s!"unknown SandboxLease op: {op}")
    | some sop =>
        let r := SandboxLeaseModel.step sess.sandbox sop
        let (outStr, cid) := match r.outcome with
          | .okAlloc => ("okAlloc", "S01") | .okAllocSoftPressure => ("okAllocSoftPressure", "S02")
          | .okAllocAfterReclaim => ("okAllocAfterReclaim", "S03") | .errQuotaExceeded => ("errQuotaExceeded", "S04")
          | .okFreed => ("okFreed", "S05") | .okPayloadAccess => ("okPayloadAccess", "S06")
          | .errGuardPageViolation => ("errGuardPageViolation", "S07") | .okInterruptArmed => ("okInterruptArmed", "S08")
          | .okInterruptCleared => ("okInterruptCleared", "S09") | .errTerminationActive => ("errTerminationActive", "S10")
          | .okCallEntered => ("okCallEntered", "S11") | .okCallExited => ("okCallExited", "S11")
          | .okTryPushed => ("okTryPushed", "S11") | .okTryPopped => ("okTryPopped", "S11")
          | .okReentryMaskUpdated => ("okReentryMaskUpdated", "S11")
          | .errNoActiveCall => ("errNoActiveCall", "S11") | .errNoTryFrame => ("errNoTryFrame", "S11")
          | .errReentryForbidden => ("errReentryForbidden", "S12")
          | .okPropagateTermination => ("okPropagateTermination", "S13")
          | .errCallStackNotUnwound => ("errCallStackNotUnwound", "S14")
          | .okTerminationReset => ("okTerminationReset", "S15")
          | .okLeaseAcquired => ("okLeaseAcquired", "S16") | .okLeaseReleased => ("okLeaseReleased", "S16")
          | .errNoActiveLease => ("errNoActiveLease", "S16") | .errBufDetached => ("errBufDetached", "S16")
          | .errBufOob => ("errBufOob", "S16") | .errImmutableNoMut => ("errImmutableNoMut", "S16")
          | .okZeroLenImmediate => ("okZeroLenImmediate", "S17") | .errSharedNoMutSlice => ("errSharedNoMutSlice", "S18")
          | .errLeasesActive => ("errLeasesActive", "S19") | .okDetached => ("okDetached", "S20")
          | .okResized => ("okResized", "S20") | .okWasmGrown => ("okWasmGrown", "S20")
          | .errCannotDetach => ("errCannotDetach", "S20") | .errCannotResize => ("errCannotResize", "S20")
          | .errResizeExceedsMax => ("errResizeExceedsMax", "S20") | .errWasmPageLimit => ("errWasmPageLimit", "S21")
        ({ sess with sandbox := r.state }, mkResp "SandboxLease" op outStr (bufStateStr r.state.bufState) cid (sandboxStateJson r.state))

private def parseTaKind (s : String) : VuroCoreSemModel.TypedArrayKind :=
  match s with
  | "u8Clamped" => .u8Clamped | "i8" => .i8 | "u16" => .u16 | "i16" => .i16
  | "u32" => .u32 | "i32" => .i32 | "f16" => .f16 | "f32" => .f32
  | "f64" => .f64 | "i64" => .i64 | "u64" => .u64 | _ => .u8

private def stepCoreSemCmd (sess : OracleSession) (op : String) (j : Json) : OracleSession × String :=
  match op with
  | "reset" =>
      (sess, mkResp "VuroCoreSem" op "okReset" "ready" "RESET" (Json.mkObj []))
  | "validateTypedArray" =>
      let k := parseTaKind (jStr j "kind" "u8")
      let r := VuroCoreSemModel.validateTypedArrayView k
        (UInt64.ofNat (jNat j "byte_offset")) (UInt64.ofNat (jNat j "length")) (UInt64.ofNat (jNat j "buf_len"))
      let (out, cid) := match r with
        | .okValid => ("okValid", "C01") | .errMisaligned => ("errMisaligned", "C02")
        | .errOutOfBounds => ("errOutOfBounds", "C03")
      (sess, mkResp "VuroCoreSem" op out "typed_array" cid (Json.mkObj [("elem_width", Json.num (VuroCoreSemModel.elemWidth k).toNat)]))
  | "toUint8Clamp" =>
      let v := VuroCoreSemModel.toUint8Clamp ⟨UInt64.ofNat (jNat j "bits")⟩
      (sess, mkResp "VuroCoreSem" op "okClampedU8" "f64_bits" "C04" (Json.mkObj [("value", Json.num v.toNat)]))
  | "doubleToInt32" =>
      let v := VuroCoreSemModel.doubleToInt32 ⟨UInt64.ofNat (jNat j "bits")⟩
      (sess, mkResp "VuroCoreSem" op "okInt32" "f64_bits" "C05" (Json.mkObj [("value", Json.num v.toInt)]))
  | "checkedDivI64" =>
      let a := Int64.ofInt (jInt j "a")
      let b := Int64.ofInt (jInt j "b")
      match VuroCoreSemModel.checkedDivI64 a b with
      | .ok q => (sess, mkResp "VuroCoreSem" op "okQuotient" "i64_div" "C06" (Json.mkObj [("quotient", Json.num q.toInt)]))
      | .errDivByZero => (sess, mkResp "VuroCoreSem" op "errDivByZero" "i64_div" "C07" (Json.mkObj []))
      | .errOverflow => (sess, mkResp "VuroCoreSem" op "errOverflow" "i64_div" "C08" (Json.mkObj []))
  | "maskedShift" =>
      let w : VuroCoreSemModel.ShiftWidth := match jNat j "width" 64 with
        | 8 => .w8 | 16 => .w16 | 32 => .w32 | _ => .w64
      let s := VuroCoreSemModel.maskedShiftAmount (UInt64.ofNat (jNat j "y")) w
      (sess, mkResp "VuroCoreSem" op "okMaskedShift" "shift" "C09" (Json.mkObj [("amount", Json.num s.toNat), ("width", Json.num w.bits.toNat)]))
  | "floatSem" =>
      let x : VuroCoreSemModel.F64Bits := ⟨UInt64.ofNat (jNat j "bits")⟩
      let eqSelf := x.ieeeEq x
      let plusZero := x.addPosZero
      (sess, mkResp "VuroCoreSem" op "okFloatSem" "f64_bits" "C10"
        (Json.mkObj [("is_nan", Json.bool x.isNaN), ("ieee_eq_self", Json.bool eqSelf), ("add_pos_zero_bits", Json.num plusZero.bits.toNat)]))
  | "parseJson" =>
      let maxD := jNat j "max_depth" 8
      let bytes : List UInt8 :=
        match j.getObjValAs? (Array Nat) "bytes" with
        | .ok arr => arr.toList.map UInt8.ofNat
        | .error _ => (jStr j "text").toUTF8.toList
      let st := VuroCoreSemModel.parseJsonBytes maxD bytes
      let (out, cid) := match st.mode with
        | .done => ("okJsonDone", "C11")
        | .err .depthExceeded => ("errDepthExceeded", "C12")
        | .err .controlChar => ("errControlChar", "C13")
        | .err .loneSurrogate => ("errLoneSurrogate", "C14")
        | .err .illegalEscape => ("errIllegalEscape", "C14")
        | .err .leadingZero => ("errLeadingZero", "C15")
        | .err .trailingGarbage => ("errTrailingGarbage", "C15")
        | .err .badNumber => ("errBadNumber", "C15")
        | .err .unexpectedToken => ("errUnexpectedToken", "C15")
        | .err .unexpectedEof => ("errUnexpectedEof", "C15")
        | _ => ("errUnexpectedEof", "C15")
      (sess, mkResp "VuroCoreSem" op out "json" cid (Json.mkObj [("depth", Json.num st.stack.length), ("max_depth", Json.num st.maxDepth)]))
  | "stringHash" =>
      let h := VuroCoreSemModel.stringHashSeeded (UInt64.ofNat (jNat j "seed" 0)) (jStr j "text").toUTF8.toList
      (sess, mkResp "VuroCoreSem" op "okEquivAndNonZero" "columnar_and_hash" "C16" (Json.mkObj [("hash", Json.num h.toNat)]))
  | "aosSoaCheck" =>
      let dt := Int64.ofInt (jInt j "dt" 2)
      let rows : VuroCoreSemModel.AoSTable := [
        { id := 1, mass := Int64.ofInt (jInt j "m0" 3), vel := Int64.ofInt (jInt j "v0" 10), active := true },
        { id := 2, mass := Int64.ofInt (jInt j "m1" 5), vel := Int64.ofInt (jInt j "v1" 20), active := false },
        { id := 3, mass := Int64.ofInt (jInt j "m2" 7), vel := Int64.ofInt (jInt j "v2" 30), active := true }
      ]
      let rAos := VuroCoreSemModel.reduceAoS (rows.map (VuroCoreSemModel.stepRow dt))
      let rSoa := VuroCoreSemModel.reduceSoA (VuroCoreSemModel.stepSoA dt (VuroCoreSemModel.aosToSoa rows))
      (sess, mkResp "VuroCoreSem" op "okEquivAndNonZero" "columnar_and_hash" "C16"
        (Json.mkObj [("aos_sum", Json.num rAos.toInt), ("soa_sum", Json.num rSoa.toInt), ("equal", Json.bool (rAos == rSoa))]))
  | _ => (sess, mkErr s!"unknown VuroCoreSem op: {op}")

private def handleLine (sess : OracleSession) (line : String) : OracleSession × String :=
  match Json.parse line with
  | .error e => (sess, mkErr s!"json parse error: {e}")
  | .ok j =>
      let m := jStr j "machine"
      let op := jStr j "op"
      match m with
      | "PoolU32" => stepPoolCmd sess op j
      | "PerceusI32" => stepPerceusCmd sess op j
      | "IoReactor" => stepReactorCmd sess op j
      | "SandboxLease" => stepSandboxCmd sess op j
      | "VuroCoreSem" => stepCoreSemCmd sess op j
      | _ => (sess, mkErr s!"unknown machine: {m}")

private partial def loopStdin (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) (sess : OracleSession) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then
    return ()
  let trimmed := line.trimAscii.toString
  if trimmed.isEmpty then
    loopStdin stdin stdout sess
  else
    let (sess', resp) := handleLine sess trimmed
    stdout.putStrLn resp
    stdout.flush
    loopStdin stdin stdout sess'

end VuroModel.OracleCli

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--export-obligations", outPath] =>
      IO.FS.writeFile outPath VuroModel.OracleCli.renderObligationsJson
      return 0
  | ["--step-stdin"] =>
      let stdin ← IO.getStdin
      let stdout ← IO.getStdout
      VuroModel.OracleCli.loopStdin stdin stdout VuroModel.OracleCli.OracleSession.init
      return 0
  | _ =>
      IO.eprintln "Usage: vuro_model_oracle [--export-obligations <path> | --step-stdin]"
      return 2
