//! Streaming aggregation for single-table queries.
//!
//! The general aggregate path materializes every visible row before WHERE
//! runs, so `SELECT SUM(chars) FROM chunk WHERE doc = $1` over a large table
//! exceeds the SQL operator budget even when only a few rows match. Here rows
//! are read lazily, filtered, and folded into one accumulator per projected
//! aggregate and group: memory grows with the number of groups, not rows.
//! Output (HAVING, ORDER BY, LIMIT) is shared with the general path, and each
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
        integer: i64,
        floating: f64,
        kind: Option<bool>,
    },
    Avg {
        index: usize,
        sum: f64,
        count: u64,
    },
    Extreme {
        index: usize,
        minimum: bool,
        selected: Option<RelationalValue>,
    },
    Expression {
        parts: Vec<Accumulator>,
    },
}

struct Group {
    accumulators: Vec<Accumulator>,
    /// First source row, read by grouped columns and expression aggregates.
    first: Option<Vec<RelationalValue>>,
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
                integer: 0,
                floating: 0.0,
                kind: None,
            },
            AggregateSource::Avg(index) => Self::Avg {
                index: *index,
                sum: 0.0,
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
            AggregateSource::Expression(aggregate) => Self::Expression {
                parts: aggregate
                    .parts
                    .iter()
                    .map(Self::new)
                    .collect::<Option<Vec<_>>>()?,
            },
        })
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
            Self::Sum {
                index,
                integer,
                floating,
                kind,
            } => {
                match &row[*index] {
                    RelationalValue::Null => {}
                    RelationalValue::Integer(value) => {
                        if *kind == Some(false) {
                            return Err(invalid("SUM input types changed within a column"));
                        }
                        *kind = Some(true);
                        *integer = integer
                            .checked_add(*value)
                            .ok_or_else(|| invalid("SUM integer overflow"))?;
                    }
                    RelationalValue::Float(value) => {
                        if *kind == Some(true) {
                            return Err(invalid("SUM input types changed within a column"));
                        }
                        *kind = Some(false);
                        *floating += value;
                        if !floating.is_finite() {
                            return Err(invalid("SUM floating-point overflow"));
                        }
                    }
                    _ => return Err(invalid("SUM requires numeric values")),
                }
                Ok(0)
            }
            Self::Avg { index, sum, count } => {
                match &row[*index] {
                    RelationalValue::Null => {}
                    RelationalValue::Integer(value) => {
                        *sum += *value as f64;
                        *count += 1;
                    }
                    RelationalValue::Float(value) => {
                        *sum += value;
                        *count += 1;
                    }
                    _ => return Err(invalid("AVG requires numeric values")),
                }
                if !sum.is_finite() {
                    return Err(invalid("AVG floating-point overflow"));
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
            Self::Sum {
                integer,
                floating,
                kind,
                ..
            } => match kind {
                Some(true) => RelationalValue::Integer(integer),
                Some(false) => RelationalValue::Float(floating),
                None => RelationalValue::Null,
            },
            Self::Avg { sum, count, .. } => {
                if count == 0 {
                    RelationalValue::Null
                } else {
                    RelationalValue::Float(sum / count as f64)
                }
            }
            Self::Extreme { selected, .. } => selected.unwrap_or(RelationalValue::Null),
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

/// Aggregate a single table without materializing its rows. `None` leaves
/// the query to the general path (joins, DISTINCT, CTEs, DISTINCT aggregates).
pub(super) fn execute_streaming_aggregate(
    state: &RelationalState,
    snapshot: u64,
    query: &Query,
    select: &sqlparser::ast::Select,
    parameters: &[RelationalValue],
    row_ids: Option<&IndexedSelectionProbe>,
) -> Result<Option<SqlResult>> {
    if query.with.is_some()
        || !select.from[0].joins.is_empty()
        || !matches!(select.distinct, None | Some(Distinct::All))
    {
        return Ok(None);
    }
    let GroupByExpr::Expressions(group_expressions, modifiers) = &select.group_by else {
        return Ok(None);
    };
    if !modifiers.is_empty() {
        return Ok(None);
    }
    let (table, columns) = query_source(state, &select.from[0].relation)?;
    let groups = group_by_expressions(group_expressions, select, &columns)?;
    let (computed, virtual_columns) =
        aggregate_virtual_columns(&columns, select, &groups, parameters)?;
    let aggregate_columns: &[QueryColumn] = if computed.is_empty() {
        &columns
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
    let fresh = || -> Vec<Accumulator> {
        projection
            .iter()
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
                first: None,
            },
        );
    }
    for row in query_source_rows(table, snapshot, row_ids, state.request_identity.as_deref())? {
        check_sql_cancelled()?;
        let row = row?;
        if !query_selection_matches(
            state,
            snapshot,
            select.selection.as_ref(),
            row_ids,
            &columns,
            &row,
            parameters,
        )? {
            continue;
        }
        let row = if computed.is_empty() {
            row.to_vec()
        } else {
            extend_aggregate_row(&columns, &virtual_columns, &computed, &row, parameters)?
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
                let bytes = entry
                    .key()
                    .len()
                    .saturating_add(projection.len() * std::mem::size_of::<Accumulator>())
                    .saturating_add(64);
                charge_query_operator_bytes(&mut charged, bytes)?;
                entry.insert(Group {
                    accumulators: fresh(),
                    first: None,
                })
            }
        };
        if group.first.is_none() {
            charge_query_operator_row(&mut charged, &row)?;
            group.first = Some(row.clone());
        }
        for accumulator in &mut group.accumulators {
            let retained = accumulator.add(&row)?;
            if retained > 0 {
                charge_query_operator_bytes(&mut charged, retained)?;
            }
        }
    }
    let mut rows = Vec::with_capacity(groups.len());
    for group in groups.into_values() {
        check_sql_cancelled()?;
        let first = group.first;
        rows.push(
            group
                .accumulators
                .into_iter()
                .zip(&projection)
                .map(|(accumulator, item)| accumulator.finish(item, first.as_ref()))
                .collect::<Result<Vec<_>>>()?,
        );
    }
    finish_aggregate_query(&projection, rows, select, query, parameters, false).map(Some)
}
