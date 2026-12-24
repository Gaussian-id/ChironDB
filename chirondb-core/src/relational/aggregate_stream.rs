//! Streaming aggregation over a table, a CTE or a join of them.
//!
//! The general aggregate path retains every row that satisfies WHERE, so
//! `SELECT SUM(chars) FROM chunk` over a large table exceeds the SQL operator
//! budget. Here the rows of [`join::JoinPlan`] are folded as they arrive into
//! one accumulator per projected aggregate and group: memory grows with the
//! number of groups (and the joined sources' hash tables), not rows. Output
//! (HAVING, ORDER BY, LIMIT) is shared with the general path, and each
//! accumulator mirrors the corresponding `aggregate_*` function exactly.
use super::*;

/// Fold state of one projected aggregate within one group.
enum Accumulator {
    /// A grouped column: read from the group's first row.
    First,
    CountStar(i64),
    Count {
        index: usize,
        count: i64,
    },
    Sum {
        index: usize,
        total: decimal::Total,
    },
    Avg {
        index: usize,
        total: decimal::Total,
        count: u64,
    },
    Extreme {
        index: usize,
        minimum: bool,
        selected: Option<RelationalValue>,
    },
    Spread {
        index: usize,
        kind: spread::SpreadKind,
        spread: spread::Spread,
    },
    Percentile {
        index: usize,
        percentile: spread::Percentile,
        values: Vec<f64>,
    },
    Expression {
        parts: Vec<Accumulator>,
    },
}

struct Group {
    accumulators: Vec<Accumulator>,
    /// Its grouped columns, in GROUP BY order; the rest of a source row can be
    /// wide, and no expression over a group may read it.
    keys: Option<Vec<RelationalValue>>,
}

impl Accumulator {
    /// `None` when the aggregate needs the general path (DISTINCT).
    fn new(projection: &AggregateProjection) -> Option<Self> {
        if projection.distinct {
            return None;
        }
        Some(match &projection.source {
            AggregateSource::GroupColumn(_) => Self::First,
            AggregateSource::CountStar => Self::CountStar(0),
            AggregateSource::Count(index) => Self::Count {
                index: *index,
                count: 0,
            },
            AggregateSource::Sum(index) => Self::Sum {
                index: *index,
                total: decimal::Total::default(),
            },
            AggregateSource::Avg(index) => Self::Avg {
                index: *index,
                total: decimal::Total::default(),
                count: 0,
            },
            AggregateSource::Min(index) => Self::Extreme {
                index: *index,
                minimum: true,
                selected: None,
            },
            AggregateSource::Max(index) => Self::Extreme {
                index: *index,
                minimum: false,
                selected: None,
            },
            AggregateSource::Spread(index, kind) => Self::Spread {
                index: *index,
                kind: *kind,
                spread: spread::Spread::default(),
            },
            AggregateSource::Percentile(index, percentile) => Self::Percentile {
                index: *index,
                percentile: *percentile,
                values: Vec::new(),
            },
            AggregateSource::Expression(aggregate) => Self::Expression {
                parts: aggregate
                    .parts
                    .iter()
                    .map(Self::new)
                    .collect::<Option<Vec<_>>>()?,
            },
        })
    }

    /// What a new accumulator takes, with the parts of an expression.
    fn bytes(&self) -> usize {
        let parts = match self {
            Self::Expression { parts } => parts.iter().map(Self::bytes).sum(),
            _ => 0,
        };
        std::mem::size_of::<Self>() + parts
    }

    /// Fold one row; returns heap bytes newly retained by this accumulator.
    fn add(&mut self, row: &[RelationalValue]) -> Result<usize> {
        match self {
            Self::First => Ok(0),
            Self::CountStar(count) => {
                *count = count.checked_add(1).ok_or_else(sql_overloaded)?;
                Ok(0)
            }
            Self::Count { index, count } => {
                if !matches!(row[*index], RelationalValue::Null) {
                    *count = count.checked_add(1).ok_or_else(sql_overloaded)?;
                }
                Ok(0)
            }
            Self::Sum { index, total } => {
                if !matches!(row[*index], RelationalValue::Null) {
                    total.add(&row[*index])?;
                }
                Ok(0)
            }
            Self::Avg {
                index,
                total,
                count,
            } => {
                if !matches!(row[*index], RelationalValue::Null) {
                    total.add_for_average(&row[*index])?;
                    *count += 1;
                }
                Ok(0)
            }
            Self::Extreme {
                index,
                minimum,
                selected,
            } => {
                let value = &row[*index];
                if matches!(value, RelationalValue::Null) {
                    return Ok(0);
                }
                let replace = match selected {
                    Some(current) => {
                        let ordering = compare_values(value, current)
                            .ok_or_else(|| invalid("MIN/MAX values are not comparable"))?;
                        (*minimum && ordering == Ordering::Less)
                            || (!*minimum && ordering == Ordering::Greater)
                    }
                    None => true,
                };
                if !replace {
                    return Ok(0);
                }
                let previous = selected.as_ref().map_or(0, memory::value_heap_bytes);
                let next = memory::value_heap_bytes(value);
                *selected = Some(value.clone());
                Ok(usize::try_from(next.saturating_sub(previous)).unwrap_or(usize::MAX))
            }
            Self::Spread { index, spread, .. } => {
                *spread = spread.merge(spread::Spread::of(&row[*index])?);
                Ok(0)
            }
            Self::Percentile { index, values, .. } => {
                let held = values.capacity();
                spread::Percentile::collect(values, &row[*index])?;
                Ok((values.capacity() - held) * std::mem::size_of::<f64>())
            }
            Self::Expression { parts } => {
                let mut retained = 0_usize;
                for part in parts {
                    retained = retained.saturating_add(part.add(row)?);
                }
                Ok(retained)
            }
        }
    }

    fn finish(
        self,
        projection: &AggregateProjection,
        first: Option<&Vec<RelationalValue>>,
    ) -> Result<RelationalValue> {
        Ok(match self {
            Self::First => {
                let AggregateSource::GroupColumn(index) = projection.source else {
                    return Err(invalid("aggregate accumulator lost its source"));
                };
                first
                    .map(|row| row[index].clone())
                    .ok_or_else(|| invalid("empty group cannot project a grouped column"))?
            }
            Self::CountStar(count) | Self::Count { count, .. } => RelationalValue::Integer(count),
            Self::Sum { total, .. } => total.sum(),
            Self::Avg { total, count, .. } => total.average(count)?,
            Self::Extreme { selected, .. } => selected.unwrap_or(RelationalValue::Null),
            Self::Spread { kind, spread, .. } => spread.finish(kind)?,
            Self::Percentile {
                percentile, values, ..
            } => percentile.finish(values),
            Self::Expression { parts } => {
                let AggregateSource::Expression(aggregate) = &projection.source else {
                    return Err(invalid("aggregate accumulator lost its source"));
                };
                let parts = parts
                    .into_iter()
                    .zip(&aggregate.parts)
                    .map(|(part, projection)| part.finish(projection, first))
                    .collect::<Result<Vec<_>>>()?;
                scalar::assign(
                    scalar::value(
                        &aggregate.expression,
                        Some(&projection.data_type),
                        &AggregateScalarRow {
                            aggregate,
                            group: Some((&parts, first)),
                        },
                        &aggregate.parameters,
                    )?,
                    &projection.data_type,
                )?
            }
        })
    }
}

/// Aggregate without materializing the source or joined rows. `None` leaves
/// the query to the general path (DISTINCT, DISTINCT aggregates).
pub(super) fn execute_streaming_aggregate(
    state: &RelationalState,
    snapshot: u64,
    query: &Query,
    select: &sqlparser::ast::Select,
    parameters: &[RelationalValue],
    row_ids: Option<&IndexedSelectionProbe>,
) -> Result<Option<SqlResult>> {
    if !matches!(select.distinct, None | Some(Distinct::All)) {
        return Ok(None);
    }
    let GroupByExpr::Expressions(group_expressions, modifiers) = &select.group_by else {
        return Ok(None);
    };
    if !modifiers.is_empty() {
        return Ok(None);
    }
    let plan = join::JoinPlan::new(state, snapshot, query, select, parameters, row_ids)?;
    let columns = plan.columns.as_slice();
    let groups = group_by_expressions(group_expressions, select, columns)?;
    let (computed, virtual_columns) =
        aggregate_virtual_columns(columns, select, &groups, parameters)?;
    let aggregate_columns: &[QueryColumn] = if computed.is_empty() {
        columns
    } else {
        &virtual_columns
    };
    let group_columns = groups
        .iter()
        .map(|expression| aggregate_argument_index(aggregate_columns, expression))
        .collect::<Result<Vec<_>>>()?;
    let projection = aggregate_projection(
        aggregate_columns,
        &select.projection,
        &group_columns,
        parameters,
    )?;
    let Some(template) = projection
        .iter()
        .map(Accumulator::new)
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(None);
    };
    drop(template);
    // A grouped column has nothing to fold, so a group keeps no state for it.
    let is_grouped =
        |item: &AggregateProjection| matches!(item.source, AggregateSource::GroupColumn(_));
    let fresh = || -> Vec<Accumulator> {
        projection
            .iter()
            .filter(|item| !is_grouped(item))
            .map(|item| Accumulator::new(item).expect("checked above"))
            .collect()
    };
    let mut charged = 0_usize;
    let mut groups = BTreeMap::<String, Group>::new();
    if group_columns.is_empty() {
        groups.insert(
            String::new(),
            Group {
                accumulators: fresh(),
                keys: None,
            },
        );
    }
    plan.for_each(&mut |row| {
        let extended;
        let row = if computed.is_empty() {
            row
        } else {
            extended = extend_aggregate_row(columns, &virtual_columns, &computed, row, parameters)?;
            extended.as_slice()
        };
        let mut key = String::new();
        for index in &group_columns {
            let part = value_key(&row[*index]);
            key.push_str(&part.len().to_string());
            key.push(':');
            key.push_str(&part);
        }
        let group = match groups.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let accumulators = fresh();
                let bytes = entry
                    .key()
                    .len()
                    .saturating_add(accumulators.iter().map(Accumulator::bytes).sum())
                    .saturating_add(64);
                charge_query_state(&mut charged, bytes)?;
                entry.insert(Group {
                    accumulators,
                    keys: None,
                })
            }
        };
        if group.keys.is_none() {
            let keys = group_columns
                .iter()
                .map(|index| row[*index].clone())
                .collect::<Vec<_>>();
            charge_query_state(&mut charged, kept_row_bytes(&keys))?;
            group.keys = Some(keys);
        }
        for accumulator in &mut group.accumulators {
            let retained = accumulator.add(row)?;
            if retained > 0 {
                charge_query_state(&mut charged, retained)?;
            }
        }
        Ok(())
    })?;
    let mut rows = Vec::with_capacity(groups.len());
    // Finishing a group reads its columns at their place in a source row.
    let mut source = vec![RelationalValue::Null; aggregate_columns.len()];
    for group in groups.into_values() {
        check_sql_cancelled()?;
        let first = group.keys.map(|keys| {
            for (index, key) in group_columns.iter().zip(keys) {
                source[*index] = key;
            }
            &source
        });
        let mut accumulators = group.accumulators.into_iter();
        rows.push(
            projection
                .iter()
                .map(|item| {
                    let accumulator = if is_grouped(item) {
                        Accumulator::First
                    } else {
                        accumulators
                            .next()
                            .ok_or_else(|| invalid("aggregate group lost its state"))?
                    };
                    accumulator.finish(item, first)
                })
                .collect::<Result<Vec<_>>>()?,
        );
    }
    finish_aggregate_query(&projection, rows, select, query, parameters, false).map(Some)
}
