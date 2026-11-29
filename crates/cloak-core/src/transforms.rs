//! Value-level transformers that need parsing: numbers and dates.
//!
//! Numbers use exact decimal arithmetic (`rust_decimal`, 28 significant
//! digits): a `numeric(18,4)` amount is never routed through binary floating
//! point. Dates are shifted with proleptic Gregorian day arithmetic.

use cloak_faker::Stream;
use rust_decimal::prelude::*;

/// Parses a PostgreSQL text-format number. Returns the value and its scale.
pub fn parse_number(text: &str) -> Option<(Decimal, u32)> {
    let text = text.trim();
    if text.is_empty()
        || text.eq_ignore_ascii_case("nan")
        || text.to_ascii_lowercase().contains("inf")
    {
        return None;
    }
    let value = Decimal::from_str_exact(text)
        .or_else(|_| Decimal::from_scientific(text))
        .ok()?;
    let scale = text
        .split_once('.')
        .map(|(_, frac)| frac.chars().take_while(char::is_ascii_digit).count() as u32)
        .unwrap_or(0);
    Some((value, scale))
}

fn render(value: Decimal, scale: u32) -> String {
    let rounded = value.round_dp_with_strategy(scale, RoundingStrategy::MidpointAwayFromZero);
    let mut out = rounded.to_string();
    // Pad to the requested scale ("12.5" -> "12.50") so formats stay stable.
    let have = out.split_once('.').map_or(0, |(_, f)| f.len() as u32);
    if scale > have {
        if have == 0 {
            out.push('.');
        }
        out.extend(std::iter::repeat_n('0', (scale - have) as usize));
    }
    if out == "-0" {
        out = "0".into();
    }
    out
}

/// value * (1 + p/100), p uniform in [min_pct, max_pct] drawn from `stream`.
pub fn noise(
    text: &str,
    stream: &mut Stream,
    min_pct: i32,
    max_pct: i32,
    decimals: Option<u8>,
) -> Option<String> {
    let (value, scale) = parse_number(text)?;
    let span = i64::from(max_pct - min_pct);
    // Micro-percent resolution keeps the factor exact in decimal.
    let micro = (stream.unit() * (span as f64) * 1_000_000.0).floor() as i64;
    let pct = Decimal::from(min_pct) + Decimal::new(micro, 6);
    let factor = Decimal::ONE + pct / Decimal::from(100);
    let result = value.checked_mul(factor)?;
    Some(render(result, decimals.map_or(scale, u32::from)))
}

/// Nearest multiple of `step`.
pub fn round(text: &str, step: &str) -> Option<String> {
    let (value, _) = parse_number(text)?;
    let (step, step_scale) = parse_number(step)?;
    let units = value
        .checked_div(step)?
        .round_dp_with_strategy(0, RoundingStrategy::MidpointAwayFromZero);
    Some(render(units.checked_mul(step)?, step_scale))
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn valid_date(y: i64, m: u32, d: u32) -> bool {
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    (1..=12).contains(&m) && d >= 1 && d <= days[(m - 1) as usize]
}

/// Shifts the leading `YYYY-MM-DD` of a date or timestamp by a keyed number
/// of days in `[-max_days, max_days]`; the time and zone part is kept.
pub fn date_shift(text: &str, stream: &mut Stream, max_days: u32) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if text.len() > 10 && !matches!(bytes[10], b' ' | b'T') {
        return None;
    }
    let y: i64 = text[..4].parse().ok()?;
    let m: u32 = text[5..7].parse().ok()?;
    let d: u32 = text[8..10].parse().ok()?;
    if !valid_date(y, m, d) {
        return None;
    }
    let width = u64::from(max_days) * 2 + 1;
    let shift = stream.below(width as usize) as i64 - i64::from(max_days);
    let (y, m, d) = civil_from_days(days_from_civil(y, m, d) + shift);
    if !(1..=9999).contains(&y) {
        return None;
    }
    Some(format!("{y:04}-{m:02}-{d:02}{}", &text[10..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_crypto::RootKey;
    use cloak_faker::Keyed;

    fn stream(value: &str) -> Stream {
        Keyed::new(&RootKey::from_bytes_for_testing([5; 32]), "d", "t").stream(value.as_bytes())
    }

    #[test]
    fn noise_stays_in_range_keeps_scale_and_is_exact() {
        for (input, scale) in [
            ("1250.00", 2),
            ("99", 0),
            ("0.0001", 4),
            ("123456789012345.6789", 4),
        ] {
            let out = noise(input, &mut stream(input), -10, 10, None).unwrap();
            let (o, s) = parse_number(&out).unwrap();
            let (i, _) = parse_number(input).unwrap();
            assert_eq!(s, scale, "{input} -> {out}");
            assert!(
                o >= i * Decimal::new(89, 2) && o <= i * Decimal::new(111, 2),
                "{input} -> {out}"
            );
        }
        assert_eq!(
            noise("12.5", &mut stream("x"), 0, 0, Some(2)).unwrap(),
            "12.50"
        );
        assert!(noise("NaN", &mut stream("x"), -1, 1, None).is_none());
        assert!(noise("abc", &mut stream("x"), -1, 1, None).is_none());
    }

    #[test]
    fn round_to_step() {
        assert_eq!(round("12350", "1000").unwrap(), "12000");
        assert_eq!(round("12500", "1000").unwrap(), "13000");
        assert_eq!(round("3.14159", "0.05").unwrap(), "3.15");
        assert_eq!(round("-7.5", "5").unwrap(), "-10");
    }

    #[test]
    fn date_shift_keeps_time_and_validity() {
        for input in [
            "2026-02-28",
            "2024-02-29 13:45:00",
            "2026-12-31T23:59:59+03",
            "0001-01-15",
        ] {
            let out = date_shift(input, &mut stream(input), 30).unwrap();
            assert_eq!(out.len(), input.len());
            assert_eq!(&out[10..], &input[10..]);
            let days = |t: &str| {
                days_from_civil(
                    t[..4].parse().unwrap(),
                    t[5..7].parse().unwrap(),
                    t[8..10].parse().unwrap(),
                )
            };
            assert!((days(&out) - days(input)).abs() <= 30);
        }
        assert!(date_shift("2026-02-30", &mut stream("x"), 5).is_none());
        assert!(date_shift("infinity", &mut stream("x"), 5).is_none());
        for z in [-800_000i64, 0, 19_000, 2_000_000] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
    }
}
