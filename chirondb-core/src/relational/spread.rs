//! `STDDEV`, `VARIANCE` and `PERCENTILE_CONT`. The first two are folded without a sum of squares (Welford, Chan):
//! that sum loses every digit of a small spread around a large value.
//! The result is DOUBLE PRECISION for every input type.
use super::*;

#[derive(Clone, Copy, Debug)]
pub(super) struct SpreadKind {
    /// Divides by `n - 1` instead of `n`.
    sample: bool,
    /// The standard deviation instead of the variance.
    root: bool,
}

impl SpreadKind {
    pub(super) fn parse(name: &str) -> Option<Self> {
        let (sample, root) = match name {
            "stddev" | "stddev_samp" => (true, true),
            "stddev_pop" => (false, true),
            "variance" | "var_samp" => (true, false),
            "var_pop" => (false, false),
            _ => return None,
        };
        Some(Self { sample, root })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Spread {
    count: u64,
    mean: f64,
    /// Sum of the squared distances to `mean`.
    squares: f64,
}

impl Spread {
    /// One value; NULL counts for nothing.
    pub(super) fn of(value: &RelationalValue) -> Result<Self> {
        Ok(match number(value)? {
            Some(mean) => Self {
                count: 1,
                mean,
                squares: 0.0,
            },
            None => Self::default(),
        })
    }

    pub(super) fn merge(self, next: Self) -> Self {
        if self.count == 0 {
            return next;
        }
        if next.count == 0 {
            return self;
        }
        let count = self.count + next.count;
        let share = next.count as f64 / count as f64;
        let delta = next.mean - self.mean;
        Self {
            count,
            mean: self.mean + delta * share,
            squares: self.squares + next.squares + delta * delta * self.count as f64 * share,
        }
    }

    pub(super) fn finish(self, kind: SpreadKind) -> Result<RelationalValue> {
        let divisor = self.count.saturating_sub(u64::from(kind.sample));
        if divisor == 0 {
            return Ok(RelationalValue::Null);
        }
        let variance = self.squares / divisor as f64;
        if !variance.is_finite() {
            return Err(invalid("STDDEV or VARIANCE floating-point overflow"));
        }
        Ok(RelationalValue::Float(if kind.root {
            variance.sqrt()
        } else {
            variance
        }))
    }
}

/// A numeric value as a float, or `None` for NULL.
fn number(value: &RelationalValue) -> Result<Option<f64>> {
    Ok(Some(match value {
        RelationalValue::Null => return Ok(None),
        RelationalValue::Integer(value) => *value as f64,
        RelationalValue::Float(value) => *value,
        RelationalValue::Decimal(value) => value
            .parse()
            .map_err(|_| invalid("NUMERIC value cannot be read as a number"))?,
        _ => return Err(invalid("aggregate requires numeric values")),
    }))
}

/// The position and direction of one `PERCENTILE_CONT` call.
#[derive(Clone, Copy, Debug)]
pub(super) struct Percentile {
    fraction: f64,
    descending: bool,
}

impl Percentile {
    // shortcut: the fraction is a literal, bind parameters need the parameter list here.
    pub(super) fn parse(fraction: &Expr, order: &sqlparser::ast::OrderByExpr) -> Result<Self> {
        let fraction = match fraction {
            Expr::Value(value) => match &value.value {
                Value::Number(number, _) => number.parse::<f64>().ok(),
                _ => None,
            },
            _ => None,
        };
        Ok(Self {
            fraction: fraction
                .filter(|fraction| (0.0..=1.0).contains(fraction))
                .ok_or_else(|| invalid("PERCENTILE_CONT needs a number between 0 and 1"))?,
            descending: !order_ascending(&order.options)?,
        })
    }

    /// Adds one value of the group; NULL is skipped.
    pub(super) fn collect(values: &mut Vec<f64>, value: &RelationalValue) -> Result<()> {
        values.extend(number(value)?);
        Ok(())
    }

    pub(super) fn finish(self, mut values: Vec<f64>) -> RelationalValue {
        if values.is_empty() {
            return RelationalValue::Null;
        }
        values.sort_unstable_by(f64::total_cmp);
        if self.descending {
            values.reverse();
        }
        let position = self.fraction * (values.len() - 1) as f64;
        let low = values[position.floor() as usize];
        let high = values[position.ceil() as usize];
        RelationalValue::Float(low + (high - low) * position.fract())
    }
}
