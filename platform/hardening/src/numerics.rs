//! Total, UB-free ECMA-262 & IEEE-754 numeric semantics (`G08`).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericError { DivByZero, Overflow, NotFinite, OutOfRange }

/// Total ECMA-262 `ToUint32` via IEEE-754 bit decomposition (zero float-to-int UB).
#[inline]
pub fn double_to_u32(x: f64) -> u32 {
    let bits = x.to_bits();
    let sign = (bits >> 63) != 0;
    let exp = ((bits >> 52) & 0x7FF) as i32 - 1023;
    if !(0..84).contains(&exp) { return 0; }
    let mantissa = (1u64 << 52) | (bits & 0x000F_FFFF_FFFF_FFFF);
    let shift = exp - 52;
    let mag = if shift < 0 { (mantissa >> (-shift)) as u32 } else { (mantissa << shift) as u32 };
    if sign { mag.wrapping_neg() } else { mag }
}

/// Total ECMA-262 `ToInt32` (`double_to_u32(x) as i32`, zero UB).
#[inline]
pub fn double_to_i32(x: f64) -> i32 { double_to_u32(x) as i32 }

/// Direct IEEE-754 binary64 -> binary16 (`roundTiesToEven`, single rounding, NaN preservation).
pub fn f64_to_f16(x: f64) -> u16 {
    let bits = x.to_bits();
    let sign = ((bits >> 48) & 0x8000) as u16;
    let exp_bits = ((bits >> 52) & 0x7FF) as i32;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;
    if exp_bits == 0x7FF {
        return if frac == 0 { sign | 0x7C00 } else { sign | 0x7E00 | (((frac >> 42) as u16) & 0x03FF) };
    }
    if exp_bits == 0 { return sign; }
    let e = exp_bits - 1023;
    if e > 15 { return sign | 0x7C00; }
    if e >= -14 {
        let shifted = frac >> 42;
        let rem = frac & ((1u64 << 42) - 1);
        let half = 1u64 << 41;
        let round_up = rem > half || (rem == half && (shifted & 1) != 0);
        let mut h_exp = (e + 15) as u16;
        let mut h_frac = (shifted as u16) + u16::from(round_up);
        if h_frac == 0x0400 { h_frac = 0; h_exp += 1; }
        return if h_exp >= 31 { sign | 0x7C00 } else { sign | (h_exp << 10) | h_frac };
    }
    if e < -25 { return sign; }
    let mant = (1u64 << 52) | frac;
    let shift = (28 - e) as u32;
    let shifted = mant >> shift;
    let rem = mant & ((1u64 << shift) - 1);
    let half = 1u64 << (shift - 1);
    let round_up = rem > half || (rem == half && (shifted & 1) != 0);
    sign | ((shifted as u16) + u16::from(round_up))
}

/// Exact IEEE-754 binary16 -> binary64 widening conversion.
pub fn f16_to_f64(bits: u16) -> f64 {
    let sign = ((bits & 0x8000) as u64) << 48;
    let exp = ((bits >> 10) & 0x1F) as u64;
    let frac = (bits & 0x03FF) as u64;
    if exp == 0 {
        if frac == 0 { return f64::from_bits(sign); }
        let (mut m, mut e) = (frac, -14i32);
        while (m & 0x0400) == 0 { m <<= 1; e -= 1; }
        return f64::from_bits(sign | (((e + 1023) as u64) << 52) | ((m & 0x03FF) << 42));
    }
    if exp == 0x1F {
        let payload = if frac == 0 { 0 } else { (1u64 << 51) | (frac << 42) };
        return f64::from_bits(sign | (0x7FFu64 << 52) | payload);
    }
    f64::from_bits(sign | ((exp + (1023 - 15)) << 52) | (frac << 42))
}

/// Total ECMA-262 `ToUint8Clamp` (round-half-to-even; `NaN`/`<=0` -> `0`; `>=255` -> `255`).
#[inline]
pub fn to_uint8_clamp(x: f64) -> u8 {
    if x.is_nan() || x <= 0.0 { return 0; }
    if x >= 255.0 { return 255; }
    let f = x.floor();
    let fi = f as u8;
    let diff = x - f;
    if diff < 0.5 { fi } else if diff > 0.5 { fi + 1 } else if (fi & 1) == 0 { fi } else { fi + 1 }
}

#[inline] pub const fn is_neg_zero(x: f64) -> bool { x.to_bits() == 0x8000_0000_0000_0000 }
#[inline] pub const fn is_pos_zero(x: f64) -> bool { x.to_bits() == 0 }
#[inline] pub fn js_add_f64(a: f64, b: f64) -> f64 { a + b }
#[inline] pub fn js_eq_f64(a: f64, b: f64) -> bool { !a.is_nan() && !b.is_nan() && a == b }
#[inline] pub fn same_value_f64(a: f64, b: f64) -> bool { (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits() }

#[inline] pub const fn checked_div_i64(a: i64, b: i64) -> Result<i64, NumericError> {
    if b == 0 { Err(NumericError::DivByZero) } else if a == i64::MIN && b == -1 { Err(NumericError::Overflow) } else { Ok(a / b) }
}
#[inline] pub const fn checked_rem_i64(a: i64, b: i64) -> Result<i64, NumericError> {
    if b == 0 { Err(NumericError::DivByZero) } else if a == i64::MIN && b == -1 { Err(NumericError::Overflow) } else { Ok(a % b) }
}
#[inline] pub const fn checked_div_i32(a: i32, b: i32) -> Result<i32, NumericError> {
    if b == 0 { Err(NumericError::DivByZero) } else if a == i32::MIN && b == -1 { Err(NumericError::Overflow) } else { Ok(a / b) }
}
#[inline] pub const fn checked_rem_i32(a: i32, b: i32) -> Result<i32, NumericError> {
    if b == 0 { Err(NumericError::DivByZero) } else if a == i32::MIN && b == -1 { Err(NumericError::Overflow) } else { Ok(a % b) }
}

#[inline] pub const fn shl_i32(x: i32, y: u32) -> i32 { x.wrapping_shl(y & 31) }
#[inline] pub const fn shr_i32(x: i32, y: u32) -> i32 { x.wrapping_shr(y & 31) }
#[inline] pub const fn ushr_i32(x: u32, y: u32) -> u32 { x.wrapping_shr(y & 31) }
#[inline] pub const fn shl_i64(x: i64, y: u32) -> i64 { x.wrapping_shl(y & 63) }
#[inline] pub const fn shr_i64(x: i64, y: u32) -> i64 { x.wrapping_shr(y & 63) }
#[inline] pub const fn ushr_i64(x: u64, y: u32) -> u64 { x.wrapping_shr(y & 63) }

/// Total, UB-free conversion of finite non-negative `f64` into `usize`.
#[inline]
pub fn try_f64_to_usize(x: f64) -> Result<usize, NumericError> {
    if !x.is_finite() { return Err(NumericError::NotFinite); }
    if x < 0.0 || x >= ((1u128 << usize::BITS) as f64) { return Err(NumericError::OutOfRange); }
    let t = x.trunc();
    if t == 0.0 { return Ok(0); }
    let bits = t.to_bits();
    let exp = ((bits >> 52) & 0x7FF) as i32 - 1023;
    let mant = (1u64 << 52) | (bits & 0x000F_FFFF_FFFF_FFFF);
    let shift = exp - 52;
    let val = if shift < 0 { mant >> (-shift) } else { mant << shift };
    usize::try_from(val).map_err(|_| NumericError::OutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_to_i32_u32_clamp_signed_zero_div_shifts_and_usize() {
        for &v in &[f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -0.0, 0.999, -0.999, 1e100, -1e100, f64::MAX] {
            assert_eq!((double_to_i32(v), double_to_u32(v)), (0, 0));
        }
        assert_eq!((double_to_i32(42.9), double_to_i32(-42.9), double_to_u32(-1.9)), (42, -42, u32::MAX));
        assert_eq!((double_to_i32(2147483648.0), double_to_i32(4294967297.0), double_to_i32(-4294967297.0)), (i32::MIN, 1, -1));
        assert_eq!((double_to_i32(1e20), double_to_i32(-1e20)), (1_661_992_960, -1_661_992_960));

        assert_eq!((to_uint8_clamp(f64::NAN), to_uint8_clamp(-0.0), to_uint8_clamp(0.5), to_uint8_clamp(1.5)), (0, 0, 0, 2));
        assert_eq!((to_uint8_clamp(2.5), to_uint8_clamp(3.5), to_uint8_clamp(254.5), to_uint8_clamp(f64::INFINITY)), (2, 4, 254, 255));
        assert!(is_neg_zero(js_add_f64(-0.0, -0.0)) && is_pos_zero(js_add_f64(-0.0, 0.0)));
        assert!(!js_eq_f64(f64::NAN, f64::NAN) && js_eq_f64(-0.0, 0.0) && same_value_f64(f64::NAN, f64::NAN) && !same_value_f64(-0.0, 0.0));

        assert_eq!(checked_div_i64(i64::MIN, -1), Err(NumericError::Overflow));
        assert_eq!(checked_rem_i64(i64::MIN, -1), Err(NumericError::Overflow));
        assert_eq!(checked_div_i64(10, 0), Err(NumericError::DivByZero));
        assert_eq!((checked_div_i64(-10, 3), checked_rem_i64(-10, 3)), (Ok(-3), Ok(-1)));

        assert_eq!((shl_i32(1, 32), shl_i32(1, 33), shr_i32(-8, 33), ushr_i32(0x8000_0000, 31)), (1, 2, -4, 1));
        assert_eq!((shl_i64(1, 64), shr_i64(-16, 65), ushr_i64(1u64 << 63, 63)), (1, -8, 1));
        assert_eq!((try_f64_to_usize(-0.0), try_f64_to_usize(42.9)), (Ok(0), Ok(42)));
        assert_eq!((try_f64_to_usize(-1.0), try_f64_to_usize(f64::NAN), try_f64_to_usize(1e30)), (Err(NumericError::OutOfRange), Err(NumericError::NotFinite), Err(NumericError::OutOfRange)));
    }

    #[test]
    fn f16_exhaustive_65536_roundtrip_and_ties_to_even() {
        for bits in 0u16..=u16::MAX {
            let f = f16_to_f64(bits);
            let back = f64_to_f16(f);
            let is_nan = (bits & 0x7C00) == 0x7C00 && (bits & 0x03FF) != 0;
            if is_nan {
                assert!(f.is_nan() && (back & 0x7C00) == 0x7C00 && (back & 0x03FF) != 0);
            } else {
                assert_eq!(back, bits, "f16 roundtrip failed for 0x{bits:04X}");
            }
        }
        assert_eq!(f64_to_f16(1.0 + 2.0_f64.powi(-11)), 0x3C00);
        assert_eq!(f64_to_f16(1.0 + 3.0 * 2.0_f64.powi(-11)), 0x3C02);
        assert_eq!(f64_to_f16(2.0_f64.powi(-25)), 0x0000);
        assert_eq!(f64_to_f16(2.0_f64.powi(-25) * 1.0001), 0x0001);
        assert_eq!((f64_to_f16(65504.0), f64_to_f16(65520.0), f64_to_f16(-65520.0), f64_to_f16(-0.0)), (0x7BFF, 0x7C00, 0xFC00, 0x8000));
    }
}
