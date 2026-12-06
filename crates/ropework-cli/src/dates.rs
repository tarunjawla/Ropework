//! Dates for key cards: reading `--expires` and showing dates, in UTC.

use std::time::{SystemTime, UNIX_EPOCH};

const DAY: u64 = 86_400;

/// Seconds since 1970.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// Read `never`, a date like `2027-06-30`, or a length of time from `now` like `90d`, `12w`,
/// `6m` or `2y` (a month is 30 days and a year 365). Returns `None` for never.
pub fn parse_expiry(text: &str, now: u64) -> Result<Option<u64>, String> {
    let wrong = || {
        format!(
            "--expires {text:?}: use a date like 2027-06-30, a time like 90d, 12w, 6m or 2y, \
             or never"
        )
    };
    if text == "never" {
        return Ok(None);
    }
    if let Some((number, unit)) = text.split_at_checked(text.len().saturating_sub(1)) {
        let days = match unit {
            "d" => Some(1),
            "w" => Some(7),
            "m" => Some(30),
            "y" => Some(365),
            _ => None,
        };
        if let Some(days) = days {
            let count: u64 = number.parse().map_err(|_| wrong())?;
            if count == 0 {
                return Err(wrong());
            }
            let seconds = count.checked_mul(days * DAY).ok_or_else(wrong)?;
            return now.checked_add(seconds).map(Some).ok_or_else(wrong);
        }
    }
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts.as_slice() else {
        return Err(wrong());
    };
    let (year, month, day): (i64, u32, u32) = (
        year.parse().map_err(|_| wrong())?,
        month.parse().map_err(|_| wrong())?,
        day.parse().map_err(|_| wrong())?,
    );
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return Err(wrong());
    }
    let days = days_from_civil(year, month, day);
    // Rejects days that don't exist, like 2027-02-30.
    if civil_from_days(days) != (year, month, day) {
        return Err(wrong());
    }
    let time = u64::try_from(days).map_err(|_| wrong())? * DAY;
    if time <= now {
        return Err(format!("--expires {text}: that date has already passed"));
    }
    Ok(Some(time))
}

/// Show a time as a date, like 2027-06-30.
pub fn show(time: u64) -> String {
    let (year, month, day) = civil_from_days((time / DAY) as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

// Howard Hinnant's algorithms for converting between days since 1970 and dates
// (https://howardhinnant.github.io/date_algorithms.html).

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JAN_1_2027: u64 = 1_798_761_600;

    #[test]
    fn dates_convert_both_ways() {
        assert_eq!(show(0), "1970-01-01");
        assert_eq!(show(JAN_1_2027), "2027-01-01");
        assert_eq!(show(JAN_1_2027 - 1), "2026-12-31");
        assert_eq!(show(951_782_400), "2000-02-29");
        for days in (0..200_000).step_by(17) {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }

    #[test]
    fn expiry_can_be_a_date_a_length_of_time_or_never() {
        let now = JAN_1_2027;
        assert_eq!(parse_expiry("never", now), Ok(None));
        assert_eq!(
            parse_expiry("2027-06-30", now).map(|t| show(t.unwrap())),
            Ok("2027-06-30".into())
        );
        assert_eq!(parse_expiry("90d", now), Ok(Some(now + 90 * DAY)));
        assert_eq!(parse_expiry("2w", now), Ok(Some(now + 14 * DAY)));
        assert_eq!(parse_expiry("6m", now), Ok(Some(now + 180 * DAY)));
        assert_eq!(parse_expiry("2y", now), Ok(Some(now + 730 * DAY)));
    }

    #[test]
    fn bad_expiry_dates_are_refused() {
        let now = JAN_1_2027;
        for text in [
            "",
            "y",
            "0d",
            "-3d",
            "2027-02-30",
            "2027-13-01",
            "27-1-1",
            "soon",
            "1.5y",
        ] {
            assert!(parse_expiry(text, now).is_err(), "{text:?}");
        }
        let passed = parse_expiry("2026-12-31", now).unwrap_err();
        assert!(passed.contains("already passed"), "{passed}");
    }
}
