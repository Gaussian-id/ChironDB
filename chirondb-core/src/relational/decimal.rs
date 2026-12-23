//! Exact arithmetic on NUMERIC values, which are stored as decimal text.
//!
//! A value is an `i128` mantissa and a scale, so results are exact up to the
//! 38 digits a DECIMAL column can declare. Division keeps at least 16
//! fractional digits, as PostgreSQL does for quotients of 1 and above.
use super::*;

pub(super) const MAX_DIGITS: u8 = 38;
/// Fractional digits a quotient (and so `AVG`) carries at least.
pub(super) const QUOTIENT_SCALE: u8 = 16;
const LIMIT: i128 = 10_i128.pow(MAX_DIGITS as u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Decimal {
    mantissa: i128,
    scale: u8,
}

fn overflow() -> GaussError {
    invalid(format!("NUMERIC result exceeds {MAX_DIGITS} digits"))
}

fn power(exponent: u8) -> Result<i128> {
    10_i128
        .checked_pow(u32::from(exponent))
        .ok_or_else(overflow)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Rounding {
    /// Half away from zero, as PostgreSQL rounds NUMERIC.
    Nearest,
    Up,
    Down,
}

impl Decimal {
    fn new(mantissa: i128, scale: u8) -> Result<Self> {
        if mantissa <= -LIMIT || mantissa >= LIMIT || scale > MAX_DIGITS {
            return Err(overflow());
        }
        Ok(Self { mantissa, scale })
    }

    pub(super) fn parse(value: &str) -> Result<Self> {
        let malformed = || invalid(format!("{value} is not a valid NUMERIC"));
        let (negative, unsigned) = match value.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, value.strip_prefix('+').unwrap_or(value)),
        };
        let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
        if whole.is_empty() && fraction.is_empty() {
            return Err(malformed());
        }
        let mut mantissa = 0_i128;
        for digit in whole.bytes().chain(fraction.bytes()) {
            if !digit.is_ascii_digit() {
                return Err(malformed());
            }
            mantissa = mantissa
                .checked_mul(10)
                .and_then(|value| value.checked_add(i128::from(digit - b'0')))
                .ok_or_else(overflow)?;
        }
        let scale = u8::try_from(fraction.len()).map_err(|_| overflow())?;
        Self::new(if negative { -mantissa } else { mantissa }, scale)
    }

    pub(super) fn scale(self) -> u8 {
        self.scale
    }

    /// Both mantissas at the larger of the two scales.
    fn align(self, other: Self) -> Result<(i128, i128, u8)> {
        let scale = self.scale.max(other.scale);
        let widen = |value: Self| {
            value
                .mantissa
                .checked_mul(power(scale - value.scale)?)
                .ok_or_else(overflow)
        };
        Ok((widen(self)?, widen(other)?, scale))
    }

    pub(super) fn add(self, other: Self) -> Result<Self> {
        let (left, right, scale) = self.align(other)?;
        Self::new(left.checked_add(right).ok_or_else(overflow)?, scale)
    }

    pub(super) fn negate(self) -> Self {
        Self {
            mantissa: -self.mantissa,
            ..self
        }
    }

    pub(super) fn subtract(self, other: Self) -> Result<Self> {
        self.add(other.negate())
    }

    /// Exact while the product fits; otherwise the fraction is rounded to
    /// what 38 digits can hold, starting with the longer operand.
    pub(super) fn multiply(mut self, mut other: Self) -> Result<Self> {
        loop {
            if let Some(product) = self.mantissa.checked_mul(other.mantissa)
                && let Some(scale) = self.scale.checked_add(other.scale)
                && let Ok(output) = Self::new(product, scale)
            {
                return Ok(output);
            }
            let longer = if self.scale >= other.scale {
                &mut self
            } else {
                &mut other
            };
            if longer.scale == 0 {
                return Err(overflow());
            }
            *longer = longer.round(longer.scale - 1, Rounding::Nearest)?;
        }
    }

    pub(super) fn divide(self, other: Self) -> Result<Self> {
        if other.mantissa == 0 {
            return Err(invalid("division by zero"));
        }
        let (numerator, denominator, scale) = self.align(other)?;
        let mut mantissa = numerator / denominator;
        let mut remainder = numerator % denominator;
        let sign = numerator.signum() * denominator.signum();
        let mut digits = 0;
        while digits < scale.max(QUOTIENT_SCALE) {
            let (Some(next), Some(dividend)) =
                (mantissa.checked_mul(10), remainder.checked_mul(10))
            else {
                break;
            };
            let next = next + dividend / denominator;
            if next.unsigned_abs() >= LIMIT.unsigned_abs() {
                break;
            }
            mantissa = next;
            remainder = dividend % denominator;
            digits += 1;
        }
        let remainder = remainder.unsigned_abs();
        if remainder >= denominator.unsigned_abs() - remainder {
            mantissa += sign;
        }
        Self::new(mantissa, digits)
    }

    pub(super) fn remainder(self, other: Self) -> Result<Self> {
        if other.mantissa == 0 {
            return Err(invalid("division by zero"));
        }
        let (left, right, scale) = self.align(other)?;
        Self::new(left % right, scale)
    }

    /// Rounded to `scale` fractional digits; a larger scale pads with zeros.
    pub(super) fn round(self, scale: u8, rounding: Rounding) -> Result<Self> {
        if scale >= self.scale {
            let mantissa = self
                .mantissa
                .checked_mul(power(scale - self.scale)?)
                .ok_or_else(overflow)?;
            return Self::new(mantissa, scale);
        }
        let divisor = power(self.scale - scale)?;
        let (quotient, remainder) = (self.mantissa / divisor, self.mantissa % divisor);
        let step = match rounding {
            Rounding::Nearest if remainder.abs() >= divisor - remainder.abs() => remainder.signum(),
            Rounding::Up if remainder > 0 => 1,
            Rounding::Down if remainder < 0 => -1,
            _ => 0,
        };
        Self::new(quotient + step, scale)
    }
}

impl From<i64> for Decimal {
    fn from(value: i64) -> Self {
        Self {
            mantissa: i128::from(value),
            scale: 0,
        }
    }
}

impl std::fmt::Display for Decimal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scale = usize::from(self.scale);
        let digits = format!(
            "{:0>width$}",
            self.mantissa.unsigned_abs(),
            width = scale + 1
        );
        let (whole, fraction) = digits.split_at(digits.len() - scale);
        let sign = if self.mantissa < 0 { "-" } else { "" };
        if fraction.is_empty() {
            write!(formatter, "{sign}{whole}")
        } else {
            write!(formatter, "{sign}{whole}.{fraction}")
        }
    }
}

/// `left <operator> right` for two NUMERIC operands.
pub(super) fn arithmetic(left: &str, operator: &BinaryOperator, right: &str) -> Result<String> {
    let (left, right) = (Decimal::parse(left)?, Decimal::parse(right)?);
    Ok(match operator {
        BinaryOperator::Plus => left.add(right)?,
        BinaryOperator::Minus => left.subtract(right)?,
        BinaryOperator::Multiply => left.multiply(right)?,
        BinaryOperator::Divide => left.divide(right)?,
        BinaryOperator::Modulo => left.remainder(right)?,
        _ => return Err(unsupported("NUMERIC operator is outside relational v1")),
    }
    .to_string())
}

/// The scale [`arithmetic`] gives a result, for the type of an expression.
pub(super) fn result_scale(operator: &BinaryOperator, left: u8, right: u8) -> u8 {
    match operator {
        BinaryOperator::Multiply => left.saturating_add(right).min(MAX_DIGITS),
        BinaryOperator::Divide => left.max(right).max(QUOTIENT_SCALE),
        _ => left.max(right),
    }
}

/// The running total of `SUM` and `AVG` over one numeric column.
#[derive(Clone, Copy, Debug, Default)]
pub(super) enum Total {
    #[default]
    Empty,
    Integer(i64),
    Float(f64),
    Decimal(Decimal),
}

impl Total {
    /// Adds one non-NULL value for `SUM`.
    pub(super) fn add(&mut self, value: &RelationalValue) -> Result<()> {
        *self = match (*self, value) {
            (Self::Empty, RelationalValue::Integer(value)) => Self::Integer(*value),
            (Self::Integer(total), RelationalValue::Integer(value)) => Self::Integer(
                total
                    .checked_add(*value)
                    .ok_or_else(|| invalid("SUM integer overflow"))?,
            ),
            (Self::Empty, RelationalValue::Float(value)) => Self::Float(*value),
            (Self::Float(total), RelationalValue::Float(value)) => {
                let total = total + value;
                if !total.is_finite() {
                    return Err(invalid("SUM floating-point overflow"));
                }
                Self::Float(total)
            }
            (Self::Empty, RelationalValue::Decimal(value)) => Self::Decimal(Decimal::parse(value)?),
            (Self::Decimal(total), RelationalValue::Decimal(value)) => {
                Self::Decimal(total.add(Decimal::parse(value)?)?)
            }
            (
                _,
                RelationalValue::Integer(_)
                | RelationalValue::Float(_)
                | RelationalValue::Decimal(_),
            ) => return Err(invalid("SUM input types changed within a column")),
            _ => return Err(invalid("SUM requires numeric values")),
        };
        Ok(())
    }

    /// Adds one non-NULL value for `AVG`, which totals integers as floats.
    pub(super) fn add_for_average(&mut self, value: &RelationalValue) -> Result<()> {
        let floating;
        let value = match value {
            RelationalValue::Integer(value) => {
                floating = RelationalValue::Float(*value as f64);
                &floating
            }
            RelationalValue::Float(_) | RelationalValue::Decimal(_) => value,
            _ => return Err(invalid("AVG requires numeric values")),
        };
        self.add(value).map_err(|error| match error {
            GaussError::InvalidRequest(message) if message.starts_with("SUM ") => {
                invalid(message.replacen("SUM", "AVG", 1))
            }
            other => other,
        })
    }

    pub(super) fn sum(self) -> RelationalValue {
        match self {
            Self::Empty => RelationalValue::Null,
            Self::Integer(value) => RelationalValue::Integer(value),
            Self::Float(value) => RelationalValue::Float(value),
            Self::Decimal(value) => RelationalValue::Decimal(value.to_string()),
        }
    }

    pub(super) fn average(self, count: u64) -> Result<RelationalValue> {
        Ok(match self {
            Self::Empty => RelationalValue::Null,
            Self::Integer(value) => RelationalValue::Float(value as f64 / count as f64),
            Self::Float(value) => RelationalValue::Float(value / count as f64),
            Self::Decimal(value) => {
                let count = i64::try_from(count).map_err(|_| overflow())?;
                RelationalValue::Decimal(value.divide(count.into())?.to_string())
            }
        })
    }
}
