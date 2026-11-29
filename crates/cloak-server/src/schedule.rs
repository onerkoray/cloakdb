//! Job schedules: five-field cron expressions evaluated at a fixed UTC
//! offset, and the loop that starts due jobs.
//!
//! `minute hour day-of-month month day-of-week`, each field `*`, a number, a
//! range `a-b`, a list `a,b` or a step `*/n` / `a-b/n`. Day of week is 0-7
//! with 0 and 7 both Sunday. When both day fields are restricted a day
//! matches if either does, as in Vixie cron. `@hourly`, `@daily`,
//! `@weekly` and `@monthly` are accepted.
//!
//! Minutes missed while the server was down are not made up.

use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    days_restricted: bool,
    weekdays_restricted: bool,
}

fn field(text: &str, min: u32, max: u32, name: &str) -> Result<(u64, bool), String> {
    let mut bits = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s
                    .parse()
                    .ok()
                    .filter(|s| *s > 0)
                    .ok_or_else(|| format!("{name}: invalid step `{s}`"))?;
                (r, step)
            }
            None => (part, 1),
        };
        let number = |s: &str| -> Result<u32, String> {
            s.parse::<u32>()
                .ok()
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| format!("{name}: `{s}` is not in {min}-{max}"))
        };
        let (from, to) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            let (a, b) = (number(a)?, number(b)?);
            if a > b {
                return Err(format!("{name}: range `{range}` runs backwards"));
            }
            (a, b)
        } else {
            let n = number(range)?;
            (n, if step > 1 { max } else { n })
        };
        let mut n = from;
        while n <= to {
            bits |= 1 << n;
            n += step;
        }
    }
    Ok((bits, text != "*"))
}

impl FromStr for Cron {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let text = match text.trim() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            other => other,
        };
        let parts: Vec<&str> = text.split_whitespace().collect();
        let [m, h, d, mo, w] = parts[..] else {
            return Err("a schedule has five fields: minute hour day month weekday".into());
        };
        let (minutes, _) = field(m, 0, 59, "minute")?;
        let (hours, _) = field(h, 0, 23, "hour")?;
        let (days, days_restricted) = field(d, 1, 31, "day of month")?;
        let (months, _) = field(mo, 1, 12, "month")?;
        let (weekdays, weekdays_restricted) = field(w, 0, 7, "day of week")?;
        let weekdays = (weekdays | (weekdays >> 7)) & 0x7f;
        Ok(Cron {
            minutes,
            hours: hours as u32,
            days: days as u32,
            months: months as u16,
            weekdays: weekdays as u8,
            days_restricted,
            weekdays_restricted,
        })
    }
}

/// A local wall-clock minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub weekday: u32,
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

impl Civil {
    /// The wall-clock minute at `unix_minute` (minutes since the epoch, UTC)
    /// in a zone `offset` minutes east of UTC.
    pub fn at(unix_minute: i64, offset: i32) -> Self {
        let local = unix_minute + i64::from(offset);
        let days = local.div_euclid(1440);
        let in_day = local.rem_euclid(1440) as u32;
        let (year, month, day) = civil_from_days(days);
        Civil {
            year,
            month,
            day,
            hour: in_day / 60,
            minute: in_day % 60,
            weekday: (days + 4).rem_euclid(7) as u32,
        }
    }

    pub fn format(&self, offset: i32) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:00{}",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            format_offset(offset)
        )
    }
}

impl Cron {
    pub fn matches(&self, t: &Civil) -> bool {
        let day = self.days & (1 << t.day) != 0;
        let weekday = self.weekdays & (1 << t.weekday) != 0;
        let day_ok = match (self.days_restricted, self.weekdays_restricted) {
            (true, true) => day || weekday,
            (true, false) => day,
            (false, true) => weekday,
            (false, false) => true,
        };
        self.minutes & (1 << t.minute) != 0
            && self.hours & (1 << t.hour) != 0
            && self.months & (1 << t.month) != 0
            && day_ok
    }

    /// Whether any minute in `(after, until]` matches.
    pub fn due(&self, after: i64, until: i64, offset: i32) -> bool {
        // Bounded so a long sleep (suspended host) cannot stall the loop.
        let from = (after + 1).max(until - 1440);
        (from..=until).any(|m| self.matches(&Civil::at(m, offset)))
    }

    /// The first matching minute after `after`, searching five years ahead
    /// (enough for `0 0 29 2 *`).
    pub fn next_after(&self, after: i64, offset: i32) -> Option<i64> {
        (after + 1..=after + 5 * 366 * 1440).find(|m| self.matches(&Civil::at(*m, offset)))
    }
}

pub fn parse_offset(text: &str) -> Result<i32, String> {
    let bad = || format!("UTC offset must look like +03:00, not `{text}`");
    let (sign, rest) = match text.as_bytes().first() {
        Some(b'+') => (1, &text[1..]),
        Some(b'-') => (-1, &text[1..]),
        _ => return Err(bad()),
    };
    let (h, m) = rest.split_once(':').ok_or_else(bad)?;
    let (h, m): (i32, i32) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if h > 14 || m > 59 || h < 0 || m < 0 {
        return Err(bad());
    }
    Ok(sign * (h * 60 + m))
}

pub fn format_offset(offset: i32) -> String {
    let sign = if offset < 0 { '-' } else { '+' };
    let a = offset.abs();
    format!("{sign}{:02}:{:02}", a / 60, a % 60)
}

pub fn unix_minute_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 60) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-11-28 17:30 UTC, a Saturday.
    const T: i64 = 1_795_887_000 / 60;

    #[test]
    fn civil_time_and_offsets() {
        let utc = Civil::at(T, 0);
        assert_eq!(
            (
                utc.year,
                utc.month,
                utc.day,
                utc.hour,
                utc.minute,
                utc.weekday
            ),
            (2026, 11, 28, 17, 30, 6)
        );
        let tr = Civil::at(T, 180);
        assert_eq!((tr.hour, tr.minute), (20, 30));
        assert_eq!(tr.format(180), "2026-11-28T20:30:00+03:00");
        assert_eq!(Civil::at(0, 0).weekday, 4);
        let leap = Civil::at(951_782_400 / 60, 0);
        assert_eq!((leap.year, leap.month, leap.day), (2000, 2, 29));
        assert_eq!(parse_offset("+03:00"), Ok(180));
        assert_eq!(parse_offset("-05:30"), Ok(-330));
        assert!(parse_offset("3").is_err() && parse_offset("+15:00").is_err());
        assert_eq!(format_offset(-330), "-05:30");
    }

    #[test]
    fn parses_fields() {
        assert!("* * * * *".parse::<Cron>().is_ok());
        assert!("*/15 2-5 1,15 * 1-5".parse::<Cron>().is_ok());
        assert_eq!("@daily".parse::<Cron>(), "0 0 * * *".parse::<Cron>());
        assert_eq!("0 0 * * 7".parse::<Cron>(), "0 0 * * 0".parse::<Cron>());
        for bad in [
            "",
            "* * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "5-1 * * * *",
            "*/0 * * * *",
            "a * * * *",
        ] {
            assert!(bad.parse::<Cron>().is_err(), "{bad}");
        }
    }

    #[test]
    fn next_runs() {
        let at = |expr: &str, offset| {
            let cron: Cron = expr.parse().unwrap();
            Civil::at(cron.next_after(T, offset).unwrap(), offset).format(offset)
        };
        // 03:15 Türkiye time, next day.
        assert_eq!(at("15 3 * * *", 180), "2026-11-29T03:15:00+03:00");
        // Weekdays only: Saturday evening -> Monday.
        assert_eq!(at("0 2 * * 1-5", 180), "2026-11-30T02:00:00+03:00");
        // Every 20 minutes.
        assert_eq!(at("*/20 * * * *", 0), "2026-11-28T17:40:00+00:00");
        // Day-of-month OR day-of-week: the 1st, or any Sunday.
        assert_eq!(at("0 0 1 * 0", 0), "2026-11-29T00:00:00+00:00");
        // Leap day.
        assert_eq!(at("0 0 29 2 *", 0), "2028-02-29T00:00:00+00:00");
        assert!(
            "0 0 31 2 *"
                .parse::<Cron>()
                .unwrap()
                .next_after(T, 0)
                .is_none()
        );
    }

    #[test]
    fn due_window() {
        let cron: Cron = "31 17 * * *".parse().unwrap();
        assert!(!cron.due(T - 1, T, 0));
        assert!(cron.due(T, T + 1, 0));
        assert!(cron.due(T, T + 5, 0));
        assert!(!cron.due(T + 1, T + 5, 0));
    }
}
