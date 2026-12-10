//! Lock-step fuzzer for Machine 5: `VuroCoreSem`
//! (`VuroCoreSemModel` <-> `vuro_hardening::{buffer_lease, numerics, json_sec, seeded_hash}` + `SoaTable`).

use std::hash::Hasher;

use vuro_hardening::buffer_lease::{validate_typed_array_view, LeaseError, TypedArrayKind};
use vuro_hardening::json_sec::{validate_json_strict, JsonSecError};
use vuro_hardening::numerics::{
    checked_div_i64, double_to_i32, js_add_f64, js_eq_f64, shl_i32, shl_i64, shr_i32, shr_i64,
    to_uint8_clamp, ushr_i32, ushr_i64, NumericError,
};
use vuro_hardening::seeded_hash::SeededHasher;
use vuro_runtime_mem::table::{ColType, SoaTable};

use crate::json_mini::escape_json_str;
use crate::oracle::{CoverageTracker, OracleClient, SplitMix64};

const TA_KINDS: [(&str, TypedArrayKind); 12] = [
    ("u8", TypedArrayKind::U8), ("u8Clamped", TypedArrayKind::U8Clamped), ("i8", TypedArrayKind::I8),
    ("u16", TypedArrayKind::U16), ("i16", TypedArrayKind::I16), ("u32", TypedArrayKind::U32),
    ("i32", TypedArrayKind::I32), ("f16", TypedArrayKind::F16), ("f32", TypedArrayKind::F32),
    ("f64", TypedArrayKind::F64), ("i64", TypedArrayKind::I64), ("u64", TypedArrayKind::U64),
];

fn step_ta(oracle: &mut OracleClient, cov: &mut CoverageTracker, name: &str, k: TypedArrayKind, off: u64, len: u64, buf: u64) -> Result<(), String> {
    let resp = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"validateTypedArray","kind":"{name}","byte_offset":{off},"length":{len},"buf_len":{buf}}}"#), Some(cov))?;
    if resp.state.get_usize("elem_width") != Some(k.elem_width()) { return Err(format!("TA width mismatch {name}")); }
    let r_out = match validate_typed_array_view(k, off, len, buf) {
        Ok(_) => "okValid", Err(LeaseError::UnalignedOffset { .. }) => "errMisaligned",
        Err(LeaseError::OutOfBounds | LeaseError::ByteLengthOverflow) => "errOutOfBounds",
        Err(e) => return Err(format!("TA err: {e:?}")),
    };
    if r_out != resp.outcome { return Err(format!("TA({name}): o={} r={r_out}", resp.outcome)); }
    Ok(())
}

fn step_f64_ops(oracle: &mut OracleClient, cov: &mut CoverageTracker, op: &str, bits: u64) -> Result<(), String> {
    let resp = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"{op}","bits":{bits}}}"#), Some(cov))?;
    let x = f64::from_bits(bits);
    match op {
        "toUint8Clamp" => if resp.state.get_u64("value") != Some(to_uint8_clamp(x) as u64) { return Err(format!("u8Clamp 0x{bits:016x}")); },
        "doubleToInt32" => if resp.state.get_i32("value") != Some(double_to_i32(x)) { return Err(format!("d2i32 0x{bits:016x}")); },
        "floatSem" => {
            let (on, oe, op0) = (resp.state.get_bool("is_nan"), resp.state.get_bool("ieee_eq_self"), resp.state.get_u64("add_pos_zero_bits"));
            let p0 = js_add_f64(x, 0.0);
            if on != Some(x.is_nan()) || oe != Some(js_eq_f64(x, x)) || (x.is_nan() && !p0.is_nan()) || (!x.is_nan() && op0 != Some(p0.to_bits())) {
                return Err(format!("floatSem mismatch 0x{bits:016x}"));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn step_div(oracle: &mut OracleClient, cov: &mut CoverageTracker, a: i64, b: i64) -> Result<(), String> {
    let resp = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"checkedDivI64","a":{a},"b":{b}}}"#), Some(cov))?;
    match (resp.outcome.as_str(), checked_div_i64(a, b)) {
        ("okQuotient", Ok(q)) if resp.state.get_i64("quotient") == Some(q) => Ok(()),
        ("errDivByZero", Err(NumericError::DivByZero)) | ("errOverflow", Err(NumericError::Overflow)) => Ok(()),
        (o, r) => Err(format!("div({a},{b}): o={o} r={r:?}")),
    }
}

fn step_shift(oracle: &mut OracleClient, cov: &mut CoverageTracker, y: u64, w: u64) -> Result<(), String> {
    let resp = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"maskedShift","y":{y},"width":{w}}}"#), Some(cov))?;
    let amt = resp.state.get_u64("amount").ok_or("amount")?;
    if amt >= w || amt != (y & (w - 1)) { return Err(format!("shift({y},{w})={amt}")); }
    let (yu, au) = (y as u32, amt as u32);
    if w == 32 && (shl_i32(1, yu) != 1i32.wrapping_shl(au) || shr_i32(-64, yu) != (-64i32).wrapping_shr(au) || ushr_i32(0x8000_0000, yu) != 0x8000_0000u32.wrapping_shr(au)) {
        return Err("32-bit shift mismatch".into());
    }
    if w == 64 && (shl_i64(1, yu) != 1i64.wrapping_shl(au) || shr_i64(-64, yu) != (-64i64).wrapping_shr(au) || ushr_i64(1u64 << 63, yu) != (1u64 << 63).wrapping_shr(au)) {
        return Err("64-bit shift mismatch".into());
    }
    Ok(())
}

fn step_json(oracle: &mut OracleClient, cov: &mut CoverageTracker, md: usize, bytes: &[u8]) -> Result<(), String> {
    let req = if bytes.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        format!(r#"{{"machine":"VuroCoreSem","op":"parseJson","max_depth":{md},"text":{}}}"#, escape_json_str(std::str::from_utf8(bytes).unwrap()))
    } else {
        let ns: Vec<String> = bytes.iter().map(u8::to_string).collect();
        format!(r#"{{"machine":"VuroCoreSem","op":"parseJson","max_depth":{md},"bytes":[{}]}}"#, ns.join(","))
    };
    let resp = oracle.step_raw(&req, Some(cov))?;
    let ok = match (resp.outcome.as_str(), validate_json_strict(bytes, md)) {
        ("okJsonDone", Ok(st)) => st.max_depth_seen <= md,
        ("errDepthExceeded", Err(JsonSecError::MaxDepthExceeded))
        | ("errControlChar", Err(JsonSecError::UnescapedControlChar { .. }))
        | ("errLoneSurrogate", Err(JsonSecError::LoneSurrogate { .. } | JsonSecError::InvalidHexEscape { .. }))
        | ("errIllegalEscape", Err(JsonSecError::InvalidEscape { .. } | JsonSecError::InvalidHexEscape { .. }))
        | ("errLeadingZero" | "errTrailingGarbage" | "errBadNumber" | "errUnexpectedToken" | "errUnexpectedEof",
           Err(JsonSecError::InvalidNumber { .. } | JsonSecError::TrailingBytes { .. } | JsonSecError::UnexpectedToken { .. }
               | JsonSecError::UnexpectedEof | JsonSecError::EmptyInput | JsonSecError::ExpectedColon { .. }
               | JsonSecError::ExpectedCommaOrEnd { .. } | JsonSecError::ExpectedObjectKey { .. })) => true,
        _ => false,
    };
    if !ok { return Err(format!("parseJson mismatch: o={} bytes={bytes:?}", resp.outcome)); }
    Ok(())
}

fn step_hash(oracle: &mut OracleClient, cov: &mut CoverageTracker, seed: u64, text: &str) -> Result<(), String> {
    let resp = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"stringHash","seed":{seed},"text":{}}}"#, escape_json_str(text)), Some(cov))?;
    let oh = resp.state.get_u64("hash").ok_or("hash")?;
    let h = SeededHasher::from_cli_seed(seed);
    let mut s = h.clone();
    for c in text.as_bytes().chunks(3) { s.write(c); }
    let rh = h.hash_str(text);
    if oh == 0 || rh == 0 || rh != s.finish() { return Err("hash invariant violated".into()); }
    Ok(())
}

fn step_soa(oracle: &mut OracleClient, cov: &mut CoverageTracker, dt: i64, m: [i64; 3], v: [i64; 3]) -> Result<(), String> {
    let req = format!(r#"{{"machine":"VuroCoreSem","op":"aosSoaCheck","dt":{dt},"m0":{},"v0":{},"m1":{},"v1":{},"m2":{},"v2":{}}}"#, m[0], v[0], m[1], v[1], m[2], v[2]);
    let resp = oracle.step_raw(&req, Some(cov))?;
    let (oa, os) = (resp.state.get_i64("aos_sum").ok_or("aos")?, resp.state.get_i64("soa_sum").ok_or("soa")?);
    let active = [true, false, true];
    let r_aos: i64 = (0..3).filter(|&i| active[i]).fold(0i64, |acc, i| acc.wrapping_add(v[i].wrapping_add(m[i].wrapping_mul(dt))));
    let mut tbl = SoaTable::new(&[ColType::U32, ColType::I64, ColType::I64], 8).map_err(|e| format!("{e}"))?;
    tbl.resize(3).map_err(|e| format!("{e}"))?;
    assert!(tbl.all_columns_aligned_64());
    tbl.col_slice_mut::<u32>(0).unwrap().copy_from_slice(&[1, 2, 3]);
    tbl.col_slice_mut::<i64>(1).unwrap().copy_from_slice(&m);
    tbl.col_slice_mut::<i64>(2).unwrap().copy_from_slice(&v);
    for (i, &a) in active.iter().enumerate() { tbl.active_mask_mut().set_to(i, a); }
    let idxs: Vec<usize> = tbl.active_mask().iter_active().collect();
    let ms = tbl.col_slice::<i64>(1).unwrap().to_vec();
    { let vs = tbl.col_slice_mut::<i64>(2).unwrap(); for &i in &idxs { vs[i] = vs[i].wrapping_add(ms[i].wrapping_mul(dt)); } }
    let r_soa = tbl.active_mask().iter_active().fold(0i64, |acc, i| acc.wrapping_add(tbl.col_slice::<i64>(2).unwrap()[i]));
    if oa != os || r_aos != r_soa || r_soa != os { return Err(format!("AoS/SoA mismatch: o=({oa},{os}) r=({r_aos},{r_soa})")); }
    Ok(())
}

pub fn run_core_sem_mbt(oracle: &mut OracleClient, cov: &mut CoverageTracker, rng: &mut SplitMix64, random_steps: usize) -> Result<(), String> {
    // 1. Boundary corpus hitting ALL 16 reachable VuroCoreSem cells (C01..C16).
    for &(name, kind) in &TA_KINDS {
        let w = kind.elem_width() as u64;
        step_ta(oracle, cov, name, kind, w * 2, 4, w * 6)?; // C01
        if w > 1 { step_ta(oracle, cov, name, kind, 1, 1, 1024)?; step_ta(oracle, cov, name, kind, 0, (u64::MAX / w) + 1, u64::MAX)?; } // C02, C03
        step_ta(oracle, cov, name, kind, w * 2, 5, w * 6)?; // C03
    }
    step_ta(oracle, cov, "u8", TypedArrayKind::U8, u64::MAX - 4, 8, u64::MAX)?; // C03

    let f64_edges: [u64; 18] = [
        0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x7FF8_0000_0000_0000, 0x7FF0_0000_0000_0000, 0xFFF0_0000_0000_0000,
        (0.5f64).to_bits(), (1.5f64).to_bits(), (2.5f64).to_bits(), (3.5f64).to_bits(), (254.5f64).to_bits(), (255.5f64).to_bits(),
        (-1.5f64).to_bits(), (42.9f64).to_bits(), (-42.9f64).to_bits(), (2_147_483_648.0f64).to_bits(),
        (4_294_967_297.0f64).to_bits(), (-4_294_967_297.0f64).to_bits(), (1e20f64).to_bits(),
    ];
    for &b in &f64_edges {
        step_f64_ops(oracle, cov, "toUint8Clamp", b)?; // C04
        step_f64_ops(oracle, cov, "doubleToInt32", b)?; // C05
        step_f64_ops(oracle, cov, "floatSem", b)?; // C10
    }
    for &(a, b) in &[(42, 7), (-10, 3), (i64::MIN, 2), (123, 0), (i64::MIN, -1)] { step_div(oracle, cov, a, b)?; } // C06..C08
    for &w in &[8u64, 16, 32, 64] { for &y in &[0u64, 1, 7, 31, 32, 63, 64, 100, u64::MAX] { step_shift(oracle, cov, y, w)?; } } // C09

    for &(md, doc) in &[
        (8, br#"{"ok":[0,-0,123,0.5,-1e+2,true,false,null,"\uD83D\uDE00"]}"#.as_slice()), // C11
        (2, b"[[[]]]"), (8, b"\"hi\x01ctrl\""), (8, br#""\uD800""#), (8, br#""\uDFFF""#), // C12..C14
        (8, br#""\a""#), (8, b"007"), (8, b"{} []"), (8, b"1."), // C14..C15
    ] { step_json(oracle, cov, md, doc)?; }

    // 10,000-deep JSON DoS test on real non-recursive validate_json_strict:
    let mut deep10k = vec![b'['; 10_000];
    deep10k.extend(std::iter::repeat(b']').take(10_000));
    assert_eq!(validate_json_strict(&deep10k, 128), Err(JsonSecError::MaxDepthExceeded));
    assert_eq!(validate_json_strict(&deep10k, 10_000).unwrap().max_depth_seen, 10_000);

    step_hash(oracle, cov, 0, "")?; step_hash(oracle, cov, 42, "vuro-formal-mbt")?; // C16
    step_soa(oracle, cov, 3, [3, 5, 7], [10, 20, 30])?;
    step_soa(oracle, cov, -4, [i64::MAX / 8, -99, 1000], [-500, 12, 777])?; // C16

    // 2. Seeded random lockstep fuzzing.
    let jcorpus: [&[u8]; 10] = [
        b"[1,2,3]", b"{\"k\":\"v\",\"n\":-0.25e2}", b"[[[[]]]]", b"\"bad\x00byte\"",
        br#""\uD800\u0041""#, br#""\x41""#, b"-01", b"true false", b"{\"a\":1,}", b"\"\\uD83D\\uDE00\"",
    ];
    for step in 0..random_steps {
        match rng.range(9) {
            0 => {
                let (name, kind) = TA_KINDS[rng.range(TA_KINDS.len())];
                let w = kind.elem_width() as u64;
                let off = if rng.range(4) == 0 { rng.range(17) as u64 } else { (rng.range(8) as u64) * w };
                let len = if w > 1 && rng.range(5) == 0 { (u64::MAX / w) + 1 } else { rng.range(12) as u64 };
                step_ta(oracle, cov, name, kind, off, len, (rng.range(128) as u64) * 2)?;
            }
            1 => step_f64_ops(oracle, cov, "toUint8Clamp", if rng.gen_bool() { f64_edges[rng.range(f64_edges.len())] } else { ((rng.range(600) as f64) * 0.5 - 20.0).to_bits() })?,
            2 => step_f64_ops(oracle, cov, "doubleToInt32", if rng.gen_bool() { f64_edges[rng.range(f64_edges.len())] } else { ((rng.next_u64() as i64) as f64 / 7.0).to_bits() })?,
            3 => {
                let (a, b) = match rng.range(6) { 0 => (i64::MIN, -1), 1 => (rng.next_u64() as i64, 0), _ => ((rng.next_u64() as i64) / 16, rng.range(31) as i64 - 15) };
                step_div(oracle, cov, a, b)?;
            }
            4 => step_shift(oracle, cov, rng.next_u64(), [8, 16, 32, 64][rng.range(4)])?,
            5 => step_f64_ops(oracle, cov, "floatSem", if rng.gen_bool() { f64_edges[rng.range(f64_edges.len())] } else { ((rng.range(100) as f64) - 50.0).to_bits() })?,
            6 => step_json(oracle, cov, 2 + rng.range(4), jcorpus[rng.range(jcorpus.len())])?,
            7 => step_hash(oracle, cov, rng.next_u64() & 0xFFFF_FFFF, &format!("vuro_key_{}_{}", step % 17, rng.range(100)))?,
            _ => step_soa(oracle, cov, rng.range(21) as i64 - 10,
                [rng.range(41) as i64 - 20, rng.range(41) as i64 - 20, rng.range(41) as i64 - 20],
                [rng.range(201) as i64 - 100, rng.range(201) as i64 - 100, rng.range(201) as i64 - 100])?,
        }
    }
    Ok(())
}
