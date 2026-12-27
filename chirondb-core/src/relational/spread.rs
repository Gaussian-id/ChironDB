//! `STDDEV`, `VARIANCE`, `MEDIAN`, `PERCENTILE_CONT` and `PERCENTILE_DISC`. The first two are folded without a sum of
//! squares (Welford, Chan): that sum loses every digit of a small spread around a large value.
//! The result is DOUBLE PRECISION for every input type, except `PERCENTILE_DISC`: it returns a value of the column.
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

/// The position and direction of one `PERCENTILE_CONT`, `PERCENTILE_DISC` or `MEDIAN` call.
#[derive(Clone, Copy, Debug)]
pub(super) struct Percentile {
    fraction: f64,
    descending: bool,
    /// Answers with a value of the column instead of a number between two.
    discrete: bool,
}

impl Percentile {
    pub(super) const MEDIAN: Self = Self {
        fraction: 0.5,
        descending: false,
        discrete: false,
    };

    // shortcut: the fraction is a literal, bind parameters need the parameter list here.
    pub(super) fn parse(
        fraction: &Expr,
        order: &sqlparser::ast::OrderByExpr,
        discrete: bool,
    ) -> Result<Self> {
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
                .ok_or_else(|| invalid("a percentile needs a number between 0 and 1"))?,
            descending: !order_ascending(&order.options)?,
            discrete,
        })
    }

    pub(super) fn is_discrete(self) -> bool {
        self.discrete
    }

    pub(super) fn finish(self, values: PercentileValues) -> Result<RelationalValue> {
        let PercentileValues {
            mut numbers,
            mut values,
        } = values;
        if self.discrete {
            if values.is_empty() {
                return Ok(RelationalValue::Null);
            }
            // The first value whose share of the group reaches the fraction.
            let rank = (self.fraction * values.len() as f64).ceil() as usize;
            let mut position = rank.clamp(1, values.len()) - 1;
            if self.descending {
                position = values.len() - 1 - position;
            }
            let mut comparable = true;
            let (_, value, _) = values.select_nth_unstable_by(position, |left, right| {
                if let (RelationalValue::Float(left), RelationalValue::Float(right)) = (left, right)
                {
                    return left.total_cmp(right);
                }
                compare_values(left, right).unwrap_or_else(|| {
                    comparable = false;
                    Ordering::Equal
                })
            });
            if !comparable {
                return Err(invalid("PERCENTILE_DISC values are not comparable"));
            }
            return Ok(value.clone());
        }
        if numbers.is_empty() {
            return Ok(RelationalValue::Null);
        }
        numbers.sort_unstable_by(f64::total_cmp);
        if self.descending {
            numbers.reverse();
        }
        let position = self.fraction * (numbers.len() - 1) as f64;
        let low = numbers[position.floor() as usize];
        let high = numbers[position.ceil() as usize];
        Ok(RelationalValue::Float(
            low + (high - low) * position.fract(),
        ))
    }
}

/// The values of one group: numbers for an interpolated answer, else the values themselves.
#[derive(Debug, Default)]
pub(super) struct PercentileValues {
    numbers: Vec<f64>,
    values: Vec<RelationalValue>,
}

impl PercentileValues {
    /// Adds one value of the group and returns the bytes it takes; NULL is skipped.
    pub(super) fn add(&mut self, percentile: Percentile, value: &RelationalValue) -> Result<usize> {
        if !percentile.discrete {
            let held = self.numbers.capacity();
            self.numbers.extend(number(value)?);
            return Ok((self.numbers.capacity() - held) * std::mem::size_of::<f64>());
        }
        if matches!(value, RelationalValue::Null) {
            return Ok(0);
        }
        let held = self.values.capacity();
        self.values.push(value.clone());
        let grown = (self.values.capacity() - held) * std::mem::size_of::<RelationalValue>();
        let heap = usize::try_from(memory::value_heap_bytes(value)).unwrap_or(usize::MAX);
        Ok(grown.saturating_add(heap))
    }
}
