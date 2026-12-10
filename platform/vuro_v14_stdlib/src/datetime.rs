// SPDX-License-Identifier: Apache-2.0
//! Pure-integer UTC `DateTime` and `Duration` (Howard Hinnant civil-calendar algorithms + RFC 3339).

use std::fmt;

const MS_SEC: i128 = 1_000;
const MS_MIN: i128 = 60 * MS_SEC;
const MS_HOUR: i128 = 60 * MS_MIN;
const MS_DAY: i128 = 24 * MS_HOUR;
const MIN_MS: i128 = (days_from_civil(0, 1, 1) as i128) * MS_DAY;
const MAX_MS: i128 = (days_from_civil(9999, 12, 31) as i128) * MS_DAY + (MS_DAY - 1);

/// Error returned on out-of-range calendar fields, arithmetic overflow, or malformed RFC 3339.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DateError {
    OutOfRange(&'static str),
    InvalidFormat(&'static str),
    Overflow,
}

impl fmt::Display for DateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange(msg) => write!(f, "date component out of range: {msg}"),
            Self::InvalidFormat(msg) => write!(f, "invalid RFC 3339 timestamp: {msg}"),
            Self::Overflow => f.write_str("datetime arithmetic overflow"),
        }
    }
}

impl std::error::Error for DateError {}

/// Returns `true` if `year` is a leap year in the proleptic Gregorian calendar.
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Returns the number of days in `(year, month)`, or `0` for invalid month numbers.
pub const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(year) { 29 } else { 28 },
        _ => 0,
    }
}

/// Converts proleptic Gregorian `(year, month, day)` to days since `1970-01-01`.
pub const fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let (m, d) = (month as u64, day as u64);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Converts days since `1970-01-01` back into proleptic Gregorian `(year, month, day)`.
pub const fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let s = z + 719_468;
    let era = if s >= 0 { s } else { s - 146_096 } / 146_097;
    let doe = (s - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((yoe as i64) + era * 400 + if m <= 2 { 1 } else { 0 }, m as u8, d as u8)
}

/// Signed integer millisecond span supporting checked arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Duration { millis: i128 }

impl Duration {
    pub const fn from_millis(millis: i128) -> Self { Self { millis } }
    pub const fn from_secs(secs: i64) -> Self { Self { millis: (secs as i128) * MS_SEC } }
    pub const fn from_mins(mins: i64) -> Self { Self { millis: (mins as i128) * MS_MIN } }
    pub const fn from_hours(hours: i64) -> Self { Self { millis: (hours as i128) * MS_HOUR } }
    pub const fn from_days(days: i64) -> Self { Self { millis: (days as i128) * MS_DAY } }
    pub const fn as_millis(self) -> i128 { self.millis }
    pub const fn as_secs(self) -> i128 { self.millis / MS_SEC }
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.millis.checked_add(rhs.millis) { Some(millis) => Some(Self { millis }), None => None }
    }
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.millis.checked_sub(rhs.millis) { Some(millis) => Some(Self { millis }), None => None }
    }
}

/// Exploded UTC calendar fields (`weekday`: `0 = Sunday ..= 6 = Saturday`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTimeParts {
    pub year: i32, pub month: u8, pub day: u8,
    pub hour: u8, pub minute: u8, pub second: u8,
    pub millis: u16, pub weekday: u8,
}

/// Pure-integer UTC instant spanning `0000-01-01T00:00:00.000Z..=9999-12-31T23:59:59.999Z`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateTime { epoch_millis: i128 }

impl DateTime {
    pub const UNIX_EPOCH: Self = Self { epoch_millis: 0 };

    fn from_checked_millis(epoch_millis: i128) -> Result<Self, DateError> {
        if !(MIN_MS..=MAX_MS).contains(&epoch_millis) {
            return Err(DateError::OutOfRange("year must stay within 0000..=9999"));
        }
        Ok(Self { epoch_millis })
    }

    pub fn from_utc_ymd_hms_ms(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8, millis: u16) -> Result<Self, DateError> {
        if !(0..=9999).contains(&year) { return Err(DateError::OutOfRange("year")); }
        let max_day = days_in_month(year, month);
        if max_day == 0 { return Err(DateError::OutOfRange("month")); }
        if day == 0 || day > max_day { return Err(DateError::OutOfRange("day")); }
        if hour > 23 { return Err(DateError::OutOfRange("hour")); }
        if minute > 59 { return Err(DateError::OutOfRange("minute")); }
        if second > 59 { return Err(DateError::OutOfRange("second")); }
        if millis > 999 { return Err(DateError::OutOfRange("millis")); }
        let days = i128::from(days_from_civil(i64::from(year), month, day));
        let tod = i128::from(hour) * MS_HOUR + i128::from(minute) * MS_MIN + i128::from(second) * MS_SEC + i128::from(millis);
        Self::from_checked_millis(days * MS_DAY + tod)
    }

    pub fn from_unix_secs(secs: i64) -> Result<Self, DateError> { Self::from_checked_millis(i128::from(secs) * MS_SEC) }
    pub fn from_unix_millis(millis: i64) -> Result<Self, DateError> { Self::from_checked_millis(i128::from(millis)) }
    pub fn unix_secs(self) -> i64 { self.epoch_millis.div_euclid(MS_SEC) as i64 }
    pub fn unix_millis(self) -> i64 { self.epoch_millis as i64 }
    pub const fn diff(self, other: Self) -> Duration { Duration { millis: self.epoch_millis - other.epoch_millis } }

    pub fn checked_add(self, delta: Duration) -> Result<Self, DateError> {
        Self::from_checked_millis(self.epoch_millis.checked_add(delta.millis).ok_or(DateError::Overflow)?)
    }

    pub fn checked_sub(self, delta: Duration) -> Result<Self, DateError> {
        Self::from_checked_millis(self.epoch_millis.checked_sub(delta.millis).ok_or(DateError::Overflow)?)
    }

    pub fn parts(self) -> DateTimeParts {
        let days = self.epoch_millis.div_euclid(MS_DAY) as i64;
        let rem = self.epoch_millis.rem_euclid(MS_DAY) as u64;
        let (year, month, day) = civil_from_days(days);
        DateTimeParts {
            year: year as i32, month, day,
            hour: (rem / 3_600_000) as u8,
            minute: ((rem % 3_600_000) / 60_000) as u8,
            second: ((rem % 60_000) / 1_000) as u8,
            millis: (rem % 1_000) as u16,
            weekday: (days + 4).rem_euclid(7) as u8,
        }
    }

    /// Parses RFC 3339 (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`), normalizing offsets to UTC.
    pub fn parse_rfc3339(input: &str) -> Result<Self, DateError> {
        let b = input.as_bytes();
        if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
            return Err(DateError::InvalidFormat("expected YYYY-MM-DDTHH:MM:SS"));
        }
        let (year, month, day) = (parse_digits(&b[0..4])? as i32, parse_digits(&b[5..7])? as u8, parse_digits(&b[8..10])? as u8);
        let (hour, minute, second) = (parse_digits(&b[11..13])? as u8, parse_digits(&b[14..16])? as u8, parse_digits(&b[17..19])? as u8);
        let (mut pos, mut millis) = (19usize, 0u16);
        if b.get(pos) == Some(&b'.') {
            pos += 1;
            let (start, mut scale) = (pos, 100u16);
            while let Some(&ch) = b.get(pos).filter(|c| c.is_ascii_digit()) {
                if pos - start >= 9 { return Err(DateError::InvalidFormat("more than 9 fractional digits")); }
                if scale > 0 { millis += u16::from(ch - b'0') * scale; scale /= 10; }
                pos += 1;
            }
            if pos == start { return Err(DateError::InvalidFormat("empty fractional seconds")); }
        }
        let offset_ms = match b.get(pos) {
            Some(b'Z' | b'z') if pos + 1 == b.len() => 0i128,
            Some(sign @ (b'+' | b'-')) if pos + 6 == b.len() && b[pos + 3] == b':' => {
                let (oh, om) = (parse_digits(&b[pos + 1..pos + 3])?, parse_digits(&b[pos + 4..pos + 6])?);
                if oh > 23 || om > 59 { return Err(DateError::OutOfRange("timezone offset")); }
                let mag = i128::from(oh) * MS_HOUR + i128::from(om) * MS_MIN;
                if *sign == b'+' { mag } else { -mag }
            }
            _ => return Err(DateError::InvalidFormat("invalid timezone designator")),
        };
        let local = Self::from_utc_ymd_hms_ms(year, month, day, hour, minute, second, millis)?;
        Self::from_checked_millis(local.epoch_millis - offset_ms)
    }

    pub fn format_rfc3339(self) -> String {
        let p = self.parts();
        if p.millis == 0 {
            format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", p.year, p.month, p.day, p.hour, p.minute, p.second)
        } else {
            self.format_rfc3339_millis()
        }
    }

    pub fn format_rfc3339_millis(self) -> String {
        let p = self.parts();
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", p.year, p.month, p.day, p.hour, p.minute, p.second, p.millis)
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.format_rfc3339()) }
}

fn parse_digits(slice: &[u8]) -> Result<u32, DateError> {
    let mut acc = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() { return Err(DateError::InvalidFormat("expected ASCII digit")); }
        acc = acc * 10 + u32::from(b - b'0');
    }
    Ok(acc)
}
