//! Unix seconds as people read them: UTC, RFC 3339, to the second.

const DAY: u64 = 86400;
/// Days in 400 years, after which the calendar repeats.
const ERA: u64 = 146_097;
/// From 0000-03-01 to 1970-01-01. Years are counted from March, so that a
/// leap day comes last.
const TO_1970: u64 = 719_468;

pub(crate) fn utc(secs: u64) -> String {
    let (days, s) = (secs / DAY + TO_1970, secs % DAY);
    let (era, day) = (days / ERA, days % ERA);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (year, month) = match month {
        0..=9 => (era * 400 + year, month + 3),
        _ => (era * 400 + year + 1, month - 9),
    };
    let (h, m, s) = (s / 3600, s / 60 % 60, s % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Only what [`utc`] writes, so a day or an hour that isn't there is None.
pub(crate) fn parse(text: &str) -> Option<u64> {
    let part = |from, to| text.get(from..to)?.parse::<u64>().ok();
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    if year < 1970 || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let (year, month) = match month {
        3.. => (year, month - 3),
        _ => (year - 1, month + 9),
    };
    let (era, year) = (year / 400, year % 400);
    let day = year * 365 + year / 4 - year / 100 + (153 * month + 2) / 5 + day - 1;
    let secs = part(11, 13)? * 3600 + part(14, 16)? * 60 + part(17, 19)?;
    let secs = (era * ERA + day - TO_1970) * DAY + secs;
    (utc(secs) == text).then_some(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_what_date_says() {
        // `date -u -d TEXT +%s`
        for (text, secs) in [
            ("1970-01-01T00:00:00Z", 0),
            ("1972-02-29T23:59:59Z", 68_255_999),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("2000-12-31T12:34:56Z", 978_266_096),
            ("2027-01-15T08:00:00Z", 1_800_000_000),
            ("2100-02-28T23:59:59Z", 4_107_542_399),
            ("2100-03-01T00:00:00Z", 4_107_542_400),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
        ] {
            assert_eq!(utc(secs), text);
            assert_eq!(parse(text), Some(secs), "{text}");
        }
        assert!(utc(u64::MAX).ends_with("Z"));
    }

    #[test]
    fn every_day_follows_the_last_and_reads_back() {
        let mut last = String::new();
        for day in 0..ERA {
            let text = utc(day * DAY);
            assert!(text > last, "{text} after {last}");
            assert_eq!(parse(&text), Some(day * DAY));
            last = text;
        }
        assert_eq!(last, "2369-12-31T00:00:00Z");
    }

    #[test]
    fn a_time_that_is_not_there_or_not_so_written_is_refused() {
        for text in [
            "",
            "1969-12-31T23:59:59Z",
            "2027-00-01T00:00:00Z",
            "2027-13-01T00:00:00Z",
            "2027-01-00T00:00:00Z",
            "2027-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2027-04-31T00:00:00Z",
            "2027-01-01T24:00:00Z",
            "2027-01-01T00:60:00Z",
            "2027-01-01T00:00:60Z",
            "2027-01-01T00:00:00",
            "2027-01-01T00:00:00z",
            "2027-01-01T00:00:00+00:00",
            "2027-01-01T00:00:00.0Z",
            "2027-01-01 00:00:00Z",
            "2027-01-01T00:00:+1Z",
            "+027-01-01T00:00:00Z",
            "2027-01-01",
            "12027-01-01T00:00:00Z",
            "2027-01-01T00:00:0\u{e9}Z",
            "1800000000",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }
}
