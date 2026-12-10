//! 3-Way Semantic Differential Check (`Lean4 VuroCoreSem` == `VURO Native / MLIR-20 ELF` == `Node v22 V8 JS + Wasm`).

use std::fs;
use std::path::Path;
use std::process::Command;

use vuro_hardening::numerics::{
    checked_div_i64, double_to_i32, js_add_f64, js_eq_f64, to_uint8_clamp, NumericError,
};
use vuro_runtime_mem::table::{ColType, SoaTable};

use crate::json_mini::{parse_json, JsonVal};
use crate::oracle::OracleClient;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DivOut {
    status: String,
    q: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FloatOut {
    is_nan: bool,
    eq_self: bool,
    plus0_bits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffBundle {
    d2i: Vec<i32>,
    u8c: Vec<u8>,
    div: Vec<DivOut>,
    shift: Vec<u64>,
    fsem: Vec<FloatOut>,
    soa: Vec<i64>,
}

const D2I_BITS: [u64; 14] = [
    0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x7FF8_0000_0000_0000,
    0x7FF0_0000_0000_0000, 0xFFF0_0000_0000_0000, 0x3FEF_F7CE_D916_872B,
    0xBFEF_F7CE_D916_872B, 0x4045_7333_3333_3333, 0xC045_7333_3333_3333,
    0x41E0_0000_0000_0000, 0x41F0_0000_0010_0000, 0xC1F0_0000_0010_0000,
    0x4415_AF1D_78B5_8C40, 0xC415_AF1D_78B5_8C40,
];

const CLAMP_BITS: [u64; 11] = [
    0x7FF8_0000_0000_0000, 0x8000_0000_0000_0000, 0x0000_0000_0000_0000,
    0xFFF0_0000_0000_0000, 0x7FF0_0000_0000_0000, 0x3FE0_0000_0000_0000,
    0x3FF8_0000_0000_0000, 0x4004_0000_0000_0000, 0x400C_0000_0000_0000,
    0x406F_D000_0000_0000, 0x406F_F000_0000_0000,
];

const DIV_PAIRS: [(i64, i64); 5] = [
    (42, 7), (-10, 3), (i64::MIN, 2), (123, 0), (i64::MIN, -1),
];

const SHIFT_PAIRS: [(u64, u64); 6] = [
    (0, 32), (31, 32), (32, 32), (100, 32), (63, 64), (129, 64),
];

const FSEM_BITS: [u64; 5] = [
    0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x7FF8_0000_0000_0000,
    0x3FF8_0000_0000_0000, 0xFFF0_0000_0000_0000,
];

const SOA_CASES: [[i64; 7]; 4] = [
    [3, 3, 10, 5, 20, 7, 30],
    [-4, 100, -500, -99, 12, 1000, 777],
    [0, 1, -100, 2, 50, 3, 200],
    [17, 99999, -42, -7, 0, 123456, 88888],
];

fn eval_lean4(oracle: &mut OracleClient) -> Result<DiffBundle, String> {
    let mut d2i = Vec::with_capacity(D2I_BITS.len());
    for &b in &D2I_BITS {
        let r = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"doubleToInt32","bits":{b}}}"#), None)?;
        d2i.push(r.state.get_i32("value").ok_or("lean d2i missing value")?);
    }
    let mut u8c = Vec::with_capacity(CLAMP_BITS.len());
    for &b in &CLAMP_BITS {
        let r = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"toUint8Clamp","bits":{b}}}"#), None)?;
        u8c.push(r.state.get_u64("value").ok_or("lean clamp missing value")? as u8);
    }
    let mut div = Vec::with_capacity(DIV_PAIRS.len());
    for &(a, b) in &DIV_PAIRS {
        let r = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"checkedDivI64","a":{a},"b":{b}}}"#), None)?;
        match r.outcome.as_str() {
            "okQuotient" => div.push(DivOut { status: "ok".into(), q: r.state.get_i64("quotient").ok_or("missing q")? }),
            "errDivByZero" => div.push(DivOut { status: "div0".into(), q: 0 }),
            "errOverflow" => div.push(DivOut { status: "ovf".into(), q: 0 }),
            other => return Err(format!("unexpected lean div outcome: {other}")),
        }
    }
    let mut shift = Vec::with_capacity(SHIFT_PAIRS.len());
    for &(y, w) in &SHIFT_PAIRS {
        let r = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"maskedShift","y":{y},"width":{w}}}"#), None)?;
        shift.push(r.state.get_u64("amount").ok_or("missing amount")?);
    }
    let mut fsem = Vec::with_capacity(FSEM_BITS.len());
    for &b in &FSEM_BITS {
        let r = oracle.step_raw(&format!(r#"{{"machine":"VuroCoreSem","op":"floatSem","bits":{b}}}"#), None)?;
        let is_nan = r.state.get_bool("is_nan").ok_or("missing is_nan")?;
        let eq_self = r.state.get_bool("ieee_eq_self").ok_or("missing ieee_eq_self")?;
        let p0 = if is_nan { 0x7FF8_0000_0000_0000 } else { r.state.get_u64("add_pos_zero_bits").ok_or("missing p0")? };
        fsem.push(FloatOut { is_nan, eq_self, plus0_bits: p0 });
    }
    let mut soa = Vec::with_capacity(SOA_CASES.len());
    for c in &SOA_CASES {
        let req = format!(
            r#"{{"machine":"VuroCoreSem","op":"aosSoaCheck","dt":{},"m0":{},"v0":{},"m1":{},"v1":{},"m2":{},"v2":{}}}"#,
            c[0], c[1], c[2], c[3], c[4], c[5], c[6]
        );
        let r = oracle.step_raw(&req, None)?;
        soa.push(r.state.get_i64("soa_sum").ok_or("missing soa_sum")?);
    }
    Ok(DiffBundle { d2i, u8c, div, shift, fsem, soa })
}

fn eval_native_rust() -> Result<DiffBundle, String> {
    let d2i = D2I_BITS.iter().map(|&b| double_to_i32(f64::from_bits(b))).collect();
    let u8c = CLAMP_BITS.iter().map(|&b| to_uint8_clamp(f64::from_bits(b))).collect();
    let div = DIV_PAIRS.iter().map(|&(a, b)| match checked_div_i64(a, b) {
        Ok(q) => DivOut { status: "ok".into(), q },
        Err(NumericError::DivByZero) => DivOut { status: "div0".into(), q: 0 },
        Err(NumericError::Overflow) => DivOut { status: "ovf".into(), q: 0 },
        Err(e) => panic!("unexpected err: {e:?}"),
    }).collect();
    let shift = SHIFT_PAIRS.iter().map(|&(y, w)| y & (w - 1)).collect();
    let fsem = FSEM_BITS.iter().map(|&b| {
        let x = f64::from_bits(b);
        let is_nan = x.is_nan();
        let eq_self = js_eq_f64(x, x);
        let plus0_bits = if is_nan { 0x7FF8_0000_0000_0000 } else { js_add_f64(x, 0.0).to_bits() };
        FloatOut { is_nan, eq_self, plus0_bits }
    }).collect();
    let mut soa = Vec::with_capacity(SOA_CASES.len());
    for c in &SOA_CASES {
        let mut tbl = SoaTable::new(&[ColType::I64, ColType::I64], 4).map_err(|e| format!("{e}"))?;
        tbl.resize(3).map_err(|e| format!("{e}"))?;
        tbl.col_slice_mut::<i64>(0).unwrap().copy_from_slice(&[c[1], c[3], c[5]]);
        tbl.col_slice_mut::<i64>(1).unwrap().copy_from_slice(&[c[2], c[4], c[6]]);
        tbl.active_mask_mut().set_to(0, true);
        tbl.active_mask_mut().set_to(1, false);
        tbl.active_mask_mut().set_to(2, true);
        let active: Vec<usize> = tbl.active_mask().iter_active().collect();
        let masses: Vec<i64> = tbl.col_slice::<i64>(0).unwrap().to_vec();
        {
            let vels = tbl.col_slice_mut::<i64>(1).unwrap();
            for &i in &active {
                vels[i] = vels[i].wrapping_add(masses[i].wrapping_mul(c[0]));
            }
        }
        let vels = tbl.col_slice::<i64>(1).unwrap();
        soa.push(tbl.active_mask().iter_active().fold(0i64, |acc, i| acc.wrapping_add(vels[i])));
    }
    Ok(DiffBundle { d2i, u8c, div, shift, fsem, soa })
}

fn parse_external_bundle(raw: &str) -> Result<DiffBundle, String> {
    let v = parse_json(raw.trim())?;
    let arr = |k: &str| -> Result<&[JsonVal], String> {
        v.get(k).and_then(JsonVal::as_arr).ok_or_else(|| format!("missing array '{k}'"))
    };
    let d2i: Result<Vec<i32>, String> = arr("doubleToInt32")?.iter()
        .map(|x| x.as_i128().and_then(|n| i32::try_from(n).ok()).ok_or_else(|| "bad d2i".to_string())).collect();
    let u8c: Result<Vec<u8>, String> = arr("toUint8Clamp")?.iter()
        .map(|x| x.as_i128().and_then(|n| u8::try_from(n).ok()).ok_or_else(|| "bad u8c".to_string())).collect();
    let div: Result<Vec<DivOut>, String> = arr("checkedDivI64")?.iter().map(|x| {
        Ok(DivOut {
            status: x.get_str("status").ok_or_else(|| "bad div status".to_string())?.to_string(),
            q: x.get_i64("q").ok_or_else(|| "bad div q".to_string())?,
        })
    }).collect();
    let shift: Result<Vec<u64>, String> = arr("maskedShift")?.iter()
        .map(|x| x.as_i128().and_then(|n| u64::try_from(n).ok()).ok_or_else(|| "bad shift".to_string())).collect();
    let fsem: Result<Vec<FloatOut>, String> = arr("floatSem")?.iter().map(|x| {
        Ok(FloatOut {
            is_nan: x.get_bool("is_nan").ok_or_else(|| "bad is_nan".to_string())?,
            eq_self: x.get_bool("eq_self").ok_or_else(|| "bad eq_self".to_string())?,
            plus0_bits: x.get_u64("plus0_bits").ok_or_else(|| "bad plus0_bits".to_string())?,
        })
    }).collect();
    let soa: Result<Vec<i64>, String> = arr("aosSoa")?.iter()
        .map(|x| x.as_i128().and_then(|n| i64::try_from(n).ok()).ok_or_else(|| "bad soa".to_string())).collect();
    Ok(DiffBundle { d2i: d2i?, u8c: u8c?, div: div?, shift: shift?, fsem: fsem?, soa: soa? })
}

fn eval_node_wasm(node_bin: &str, script_path: &Path) -> Result<DiffBundle, String> {
    let out = Command::new(node_bin)
        .arg(script_path)
        .output()
        .map_err(|e| format!("failed to run `{node_bin} {}`: {e}", script_path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "node wasm oracle failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8(out.stdout).map_err(|e| format!("bad utf8: {e}"))?;
    parse_external_bundle(&stdout)
}

pub fn run_three_way_diff(
    oracle: &mut OracleClient,
    mbt_root: &Path,
    node_bin: &str,
    mlir_elf_json: Option<&Path>,
) -> Result<(usize, bool), String> {
    let lean = eval_lean4(oracle)?;
    let native = eval_native_rust()?;
    let wasm = eval_node_wasm(node_bin, &mbt_root.join("diff3/node_wasm_oracle.mjs"))?;

    if lean != native {
        return Err(format!("3-way diff FAILED: Lean4 != VURO Native Rust:\n  lean  ={lean:?}\n  native={native:?}"));
    }
    if lean != wasm {
        return Err(format!("3-way diff FAILED: Lean4 != Node v22 V8+Wasm:\n  lean={lean:?}\n  wasm={wasm:?}"));
    }

    let mut mlir_verified = false;
    if let Some(p) = mlir_elf_json {
        let raw = fs::read_to_string(p).map_err(|e| format!("failed to read {}: {e}", p.display()))?;
        let mlir = parse_external_bundle(&raw)?;
        if lean != mlir {
            return Err(format!("3-way diff FAILED: Lean4 != VURO MLIR-20 Native ELF:\n  lean={lean:?}\n  mlir={mlir:?}"));
        }
        mlir_verified = true;
    }

    let total_vectors = D2I_BITS.len()
        + CLAMP_BITS.len()
        + DIV_PAIRS.len()
        + SHIFT_PAIRS.len()
        + FSEM_BITS.len()
        + SOA_CASES.len();
    Ok((total_vectors, mlir_verified))
}
