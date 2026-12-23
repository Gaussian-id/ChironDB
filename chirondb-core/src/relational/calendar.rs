//! Calendar arithmetic for SQL dates and timestamps: truncation, buckets,
//! field extraction, interval addition and `TO_CHAR`.
//!
//! A TIMESTAMPTZ is always UTC here, so every result matches PostgreSQL with
//! `TimeZone = 'UTC'`. An interval is syntax only: it is read where it is
//! added, and it is never a stored or projected value.
use super::*;
use chrono::{DateTime, Datelike, Days, Months, NaiveDate, NaiveDateTime, TimeDelta, Timelike};

/// PostgreSQL's three interval parts, which are added in this order.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Interval {
    months: i64,
    days: i64,
    micros: i64,
}

fn out_of_range() -> GaussError {
    invalid("timestamp is out of range")
}

/// The point in time a DATE (its midnight) or TIMESTAMPTZ names; `None` for NULL.
pub(super) fn moment(value: &RelationalValue) -> Result<Option<NaiveDateTime>> {
    match value {
        RelationalValue::Null => Ok(None),
        RelationalValue::Date(date) => NaiveDate::parse_from_str(date, "%Y-%m-%d")
            .ok()
            .and_then(|date| date.and_hms_opt(0, 0, 0))
            .map(Some)
            .ok_or_else(|| invalid("date must use YYYY-MM-DD")),
        RelationalValue::TimestampUtc(timestamp) => DateTime::parse_from_rfc3339(timestamp)
            .map(|timestamp| Some(timestamp.naive_utc()))
            .map_err(|_| invalid("timestamp must be valid RFC 3339")),
        _ => Err(invalid("a DATE or TIMESTAMPTZ value is required")),
    }
}

/// RFC 3339 has four-digit years, so other results could not be read back.
fn in_range(at: NaiveDateTime) -> Result<NaiveDateTime> {
    if (0..=9999).contains(&at.year()) {
        Ok(at)
    } else {
        Err(out_of_range())
    }
}

pub(super) fn timestamp(at: NaiveDateTime) -> Result<RelationalValue> {
    Ok(RelationalValue::TimestampUtc(
        in_range(at)?
            .and_utc()
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
    ))
}

pub(super) fn date(at: NaiveDateTime) -> Result<RelationalValue> {
    Ok(RelationalValue::Date(
        in_range(at)?.format("%Y-%m-%d").to_string(),
    ))
}

/// Text cast to a date or timestamp; a text without an offset is UTC.
pub(super) fn parse_moment(text: &str) -> Result<NaiveDateTime> {
    let text = text.trim();
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(&timestamp_text(text)) {
        return Ok(timestamp.naive_utc());
    }
    ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(text, format).ok())
        .or_else(|| {
            NaiveDate::parse_from_str(text, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
        })
        .ok_or_else(|| invalid(format!("{text:?} is not a valid date or timestamp")))
}

/// PostgreSQL's text form of a TIMESTAMPTZ, as the wire protocol prints it.
pub(super) fn timestamp_as_text(at: NaiveDateTime) -> String {
    let micros = at.nanosecond() % 1_000_000_000 / 1_000;
    let fraction = if micros == 0 {
        String::new()
    } else {
        format!(".{micros:06}").trim_end_matches('0').to_string()
    };
    format!("{}{fraction}+00", at.format("%Y-%m-%d %H:%M:%S"))
}

/// A literal or parameter compared with a column of type `column`. A DATE and
/// a TIMESTAMPTZ compare with each other, so such an operand keeps its type,
/// and a NUMERIC column compares with a number of any scale.
pub(super) fn comparison_value(
    expression: &Expr,
    column: &RelationalType,
    parameters: &[RelationalValue],
    cursor: &mut usize,
) -> Result<RelationalValue> {
    let temporal = |data_type: &RelationalType| {
        matches!(
            data_type,
            RelationalType::Date | RelationalType::TimestampUtc
        )
    };
    let own = match expression {
        _ if !temporal(column) => None,
        Expr::Cast { data_type, .. } => relational_type(data_type).ok(),
        Expr::Value(value) => match &value.value {
            Value::Placeholder(placeholder) => scalar::parameter(placeholder, parameters)?
                .as_ref()
                .and_then(scalar::value_type),
            _ => None,
        },
        _ => None,
    };
    let any_scale = RelationalType::Decimal {
        precision: decimal::MAX_DIGITS,
        scale: decimal::MAX_DIGITS,
    };
    let expected = match (&own, column) {
        (Some(own), _) if temporal(own) => own,
        (_, RelationalType::Decimal { .. }) => &any_scale,
        _ => column,
    };
    expression_value(expression, expected, parameters, cursor)
}

/// `value` as an index key of a `column`-typed column, or `None` when no value
/// of that type can equal it (a DATE column against a time within a day, or a
/// NUMERIC one against more digits than it keeps).
pub(super) fn probe_value(
    value: RelationalValue,
    column: &RelationalType,
) -> Result<Option<RelationalValue>> {
    let at = match (&value, column) {
        (RelationalValue::Date(_), RelationalType::TimestampUtc)
        | (RelationalValue::TimestampUtc(_), RelationalType::Date) => moment(&value)?,
        (RelationalValue::Decimal(number), RelationalType::Decimal { precision, scale }) => {
            // Trailing zeros do not count: 7.500 can equal a NUMERIC(4,1).
            let fits = decimal_parts(number).is_some_and(|(_, whole, fraction)| {
                validate_decimal(&format!("{whole}.{fraction}"), *precision, *scale).is_ok()
            });
            if !fits {
                return Ok(None);
            }
            None
        }
        _ => None,
    };
    match at {
        None => Ok(Some(value)),
        Some(at) if *column == RelationalType::TimestampUtc => timestamp(at).map(Some),
        Some(at) if at.date().and_hms_opt(0, 0, 0) == Some(at) => date(at).map(Some),
        Some(_) => Ok(None),
    }
}

pub(super) fn is_interval(expression: &Expr) -> bool {
    match expression {
        Expr::Nested(inner) => is_interval(inner),
        Expr::Interval(_) => true,
        Expr::Cast { data_type, .. } => matches!(data_type, DataType::Interval { .. }),
        _ => false,
    }
}

/// `ts + interval`, `interval + ts` or `ts - interval`.
pub(super) fn is_interval_arithmetic(expression: &Expr) -> bool {
    matches!(
        expression,
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Plus | BinaryOperator::Minus,
            right,
        } if is_interval(left) || is_interval(right)
    )
}

/// The interval an [`is_interval`] expression spells.
pub(super) fn interval(expression: &Expr) -> Result<Interval> {
    let (value, field) = match expression {
        Expr::Nested(inner) => return interval(inner),
        Expr::Interval(interval)
            if interval.leading_precision.is_none()
                && interval.last_field.is_none()
                && interval.fractional_seconds_precision.is_none() =>
        {
            (&*interval.value, interval.leading_field.as_ref())
        }
        Expr::Cast {
            expr,
            data_type:
                DataType::Interval {
                    fields: None,
                    precision: None,
                },
            ..
        } => (&**expr, None),
        _ => {
            return Err(unsupported(
                "interval field ranges and precision are outside relational v1",
            ));
        }
    };
    let Expr::Value(value) = value else {
        return Err(unsupported("an interval must be a string literal"));
    };
    let Value::SingleQuotedString(text) = &value.value else {
        return Err(unsupported("an interval must be a string literal"));
    };
    match field {
        Some(field) => parse_interval(&format!("{text} {field}")),
        None => parse_interval(text),
    }
}

/// `'1 month'`, `'1 day 2 hours'`, `'-3 weeks'`: whole numbers with units.
pub(super) fn parse_interval(text: &str) -> Result<Interval> {
    let overflow = || invalid(format!("interval {text:?} is out of range"));
    let mut interval = Interval::default();
    let mut tokens = text.split_whitespace().peekable();
    if tokens.peek().is_none() {
        return Err(invalid("interval is empty"));
    }
    while let Some(amount) = tokens.next() {
        let amount = amount.parse::<i64>().map_err(|_| {
            unsupported(format!(
                "interval {text:?} must be whole numbers with units, such as '1 month 2 days'"
            ))
        })?;
        let unit = tokens.next().unwrap_or_default().to_ascii_lowercase();
        let (part, factor) = match unit.as_str() {
            "microsecond" | "microseconds" | "us" => (&mut interval.micros, 1),
            "millisecond" | "milliseconds" | "ms" => (&mut interval.micros, 1_000),
            "second" | "seconds" | "sec" | "secs" | "s" => (&mut interval.micros, 1_000_000),
            "minute" | "minutes" | "min" | "mins" => (&mut interval.micros, 60_000_000),
            "hour" | "hours" | "h" => (&mut interval.micros, 3_600_000_000),
            "day" | "days" | "d" => (&mut interval.days, 1),
            "week" | "weeks" | "w" => (&mut interval.days, 7),
            "month" | "months" | "mon" | "mons" => (&mut interval.months, 1),
            "quarter" | "quarters" => (&mut interval.months, 3),
            "year" | "years" => (&mut interval.months, 12),
            _ => {
                return Err(unsupported(format!(
                    "interval {text:?} must name its units, from microseconds to years"
                )));
            }
        };
        *part = amount
            .checked_mul(factor)
            .and_then(|amount| part.checked_add(amount))
            .ok_or_else(overflow)?;
    }
    Ok(interval)
}

/// `at + interval`, or `at - interval` when `subtract`. A day that the target
/// month does not have becomes that month's last day.
pub(super) fn shift(
    at: NaiveDateTime,
    interval: Interval,
    subtract: bool,
) -> Result<NaiveDateTime> {
    let signed = |part: i64| {
        if subtract {
            part.checked_neg()
        } else {
            Some(part)
        }
    };
    let shifted = || {
        let months = signed(interval.months)?;
        let count = Months::new(u32::try_from(months.unsigned_abs()).ok()?);
        let at = if months < 0 {
            at.checked_sub_months(count)?
        } else {
            at.checked_add_months(count)?
        };
        at.checked_add_signed(TimeDelta::try_days(signed(interval.days)?)?)?
            .checked_add_signed(TimeDelta::microseconds(signed(interval.micros)?))
    };
    shifted().ok_or_else(out_of_range)
}

/// `DATE_TRUNC(unit, at)`; weeks start on Monday.
pub(super) fn date_trunc(unit: &str, at: NaiveDateTime) -> Result<NaiveDateTime> {
    let day = at.date();
    let first = |month| NaiveDate::from_ymd_opt(at.year(), month, 1);
    let midnight = |day: Option<NaiveDate>| day.and_then(|day| day.and_hms_opt(0, 0, 0));
    match unit.to_ascii_lowercase().as_str() {
        "second" => day.and_hms_opt(at.hour(), at.minute(), at.second()),
        "minute" => day.and_hms_opt(at.hour(), at.minute(), 0),
        "hour" => day.and_hms_opt(at.hour(), 0, 0),
        "day" => midnight(Some(day)),
        "week" => midnight(
            day.checked_sub_days(Days::new(u64::from(day.weekday().num_days_from_monday()))),
        ),
        "month" => midnight(first(at.month())),
        "quarter" => midnight(first(at.month0() / 3 * 3 + 1)),
        "year" => midnight(first(1)),
        _ => {
            return Err(unsupported(format!(
                "date_trunc unit {unit:?} is outside relational v1 (second through year)"
            )));
        }
    }
    .ok_or_else(out_of_range)
}

/// TimescaleDB's `time_bucket(width, ts)`: the start of the `width`-wide
/// bucket containing `at`. Fixed widths align to Monday 2000-01-03 00:00 UTC
/// and month widths to 2000-01-01, TimescaleDB's default origins.
pub(super) fn time_bucket(width: Interval, at: NaiveDateTime) -> Result<NaiveDateTime> {
    const ORIGIN_MICROS: i128 = 946_857_600 * 1_000_000;
    const ORIGIN_MONTH: i64 = 2000 * 12;
    let fixed = i128::from(width.days) * 86_400_000_000 + i128::from(width.micros);
    if width.months != 0 && (width.days != 0 || width.micros != 0) {
        return Err(unsupported(
            "time_bucket width cannot mix months with days or time",
        ));
    }
    if width.months < 0 || (width.months == 0 && fixed <= 0) {
        return Err(invalid("time_bucket width must be positive"));
    }
    if width.months > 0 {
        let month = i64::from(at.year()) * 12 + i64::from(at.month0());
        let bucket = ORIGIN_MONTH + (month - ORIGIN_MONTH).div_euclid(width.months) * width.months;
        return i32::try_from(bucket.div_euclid(12))
            .ok()
            .and_then(|year| {
                NaiveDate::from_ymd_opt(year, bucket.rem_euclid(12) as u32 + 1, 1)?
                    .and_hms_opt(0, 0, 0)
            })
            .ok_or_else(out_of_range);
    }
    let micros = i128::from(at.and_utc().timestamp_micros());
    let bucket = ORIGIN_MICROS + (micros - ORIGIN_MICROS).div_euclid(fixed) * fixed;
    i64::try_from(bucket)
        .ok()
        .and_then(DateTime::from_timestamp_micros)
        .map(|bucket| bucket.naive_utc())
        .ok_or_else(out_of_range)
}

/// The type of an `EXTRACT` field. PostgreSQL returns NUMERIC for all of them;
/// whole-number fields are BIGINT here so that they print the same (`2026`).
pub(super) fn part_type(field: &str) -> RelationalType {
    match field.to_ascii_lowercase().as_str() {
        "second" | "epoch" => RelationalType::Float,
        _ => RelationalType::BigInt,
    }
}

/// `EXTRACT(field FROM at)`.
pub(super) fn part(field: &str, at: NaiveDateTime) -> Result<RelationalValue> {
    let whole = match field.to_ascii_lowercase().as_str() {
        "year" => i64::from(at.year()),
        "quarter" => i64::from(at.month0() / 3 + 1),
        "month" => i64::from(at.month()),
        "week" => i64::from(at.iso_week().week()),
        "day" => i64::from(at.day()),
        "dow" => i64::from(at.weekday().num_days_from_sunday()),
        "isodow" => i64::from(at.weekday().number_from_monday()),
        "doy" => i64::from(at.ordinal()),
        "hour" => i64::from(at.hour()),
        "minute" => i64::from(at.minute()),
        "second" => {
            return Ok(RelationalValue::Float(
                f64::from(at.second()) + f64::from(at.nanosecond() / 1_000) / 1e6,
            ));
        }
        "epoch" => {
            return Ok(RelationalValue::Float(
                at.and_utc().timestamp_micros() as f64 / 1e6,
            ));
        }
        _ => {
            return Err(unsupported(format!(
                "date field {field} is outside relational v1"
            )));
        }
    };
    Ok(RelationalValue::Integer(whole))
}

/// `TO_CHAR(at, pattern)`. A letter outside the supported patterns is refused
/// rather than copied, so an unsupported pattern never prints a wrong label.
pub(super) fn to_char(at: NaiveDateTime, pattern: &str) -> Result<String> {
    // Longest first where one pattern starts another.
    const PATTERNS: [&str; 13] = [
        "MONTH", "YYYY", "HH24", "MON", "DDD", "DAY", "MM", "MI", "DD", "DY", "SS", "IW", "Q",
    ];
    let mut output = String::new();
    let mut rest = pattern;
    while let Some(next) = rest.chars().next() {
        if let Some(quoted) = rest.strip_prefix('"') {
            let (literal, after) = quoted.split_once('"').unwrap_or((quoted, ""));
            output.push_str(literal);
            rest = after;
            continue;
        }
        if !next.is_ascii_alphabetic() {
            output.push(next);
            rest = &rest[next.len_utf8()..];
            continue;
        }
        let refused = || unsupported(format!("to_char pattern {rest:?} is outside relational v1"));
        let (name, written) = PATTERNS
            .iter()
            .find_map(|name| {
                let written = rest.get(..name.len())?;
                written
                    .eq_ignore_ascii_case(name)
                    .then_some((*name, written))
            })
            .ok_or_else(refused)?;
        let text = match name {
            "YYYY" => format!("{:04}", at.year()),
            "Q" => (at.month0() / 3 + 1).to_string(),
            "MM" => format!("{:02}", at.month()),
            "IW" => format!("{:02}", at.iso_week().week()),
            "DDD" => format!("{:03}", at.ordinal()),
            "DD" => format!("{:02}", at.day()),
            "HH24" => format!("{:02}", at.hour()),
            "MI" => format!("{:02}", at.minute()),
            "SS" => format!("{:02}", at.second()),
            _ => {
                // PostgreSQL pads full names to nine characters.
                let text = match name {
                    "MONTH" => format!("{:<9}", at.format("%B")),
                    "DAY" => format!("{:<9}", at.format("%A")),
                    "MON" => at.format("%b").to_string(),
                    _ => at.format("%a").to_string(),
                };
                // `MONTH`, `Month` and `month` choose the case of the name.
                if written == name {
                    text.to_uppercase()
                } else if written[1..] != name[1..].to_ascii_lowercase() {
                    return Err(refused());
                } else if written.starts_with(|first: char| first.is_ascii_lowercase()) {
                    text.to_lowercase()
                } else {
                    text
                }
            }
        };
        output.push_str(&text);
        rest = &rest[name.len()..];
    }
    Ok(output)
}
