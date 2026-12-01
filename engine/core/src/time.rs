//! Minimal time helpers.
//!
//! The engine stores timestamps as Unix milliseconds (`i64`). Formatting is
//! implemented locally instead of pulling a date-time crate into the engine
//! core, and always renders UTC in RFC 3339 form.

/// Current wall clock time in Unix milliseconds.
pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Converts days since the Unix epoch to a civil (year, month, day) date.
///
/// Implementation of Howard Hinnant's `civil_from_days` algorithm; valid for
/// the whole `i64` range used by the engine.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Formats Unix milliseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` (always UTC).
pub fn format_rfc3339_millis(millis: i64) -> String {
    let seconds = millis.div_euclid(1_000);
    let millis_part = millis.rem_euclid(1_000);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3_600;
    let minute = (second_of_day % 3_600) / 60;
    let second = second_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis_part:03}Z")
}

/// Human readable duration such as `3s`, `12m`, `4h`.
pub fn format_duration_millis(millis: i64) -> String {
    let millis = millis.max(0);
    if millis < 1_000 {
        format!("{millis}ms")
    } else if millis < 60_000 {
        format!("{}s", millis / 1_000)
    } else if millis < 3_600_000 {
        format!("{}m", millis / 60_000)
    } else if millis < 86_400_000 {
        format!("{}h", millis / 3_600_000)
    } else {
        format!("{}d", millis / 86_400_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_epoch() {
        assert_eq!(format_rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn formats_known_instant() {
        // 2026-11-17T19:18:00.250Z
        assert_eq!(
            format_rfc3339_millis(1_794_943_080_250),
            "2026-11-17T19:18:00.250Z"
        );
    }

    #[test]
    fn formats_leap_day() {
        assert_eq!(
            format_rfc3339_millis(1_709_164_800_000),
            "2024-02-29T00:00:00.000Z"
        );
    }

    #[test]
    fn durations_are_compact() {
        assert_eq!(format_duration_millis(12), "12ms");
        assert_eq!(format_duration_millis(3_000), "3s");
        assert_eq!(format_duration_millis(120_000), "2m");
    }
}
