//! `UNION` and `UNION ALL`, taken apart into the queries they join.
//!
//! Execution and both authorization walks use the same parts, so no query runs
//! that was not checked.
use super::*;
use sqlparser::ast::{SetOperator, SetQuantifier};

/// The queries of a union, in order.
#[derive(Default)]
pub(super) struct Union {
    pub(super) queries: Vec<Query>,
    /// How many queries, from the first, stand before or in the last `UNION`
    /// without ALL: their rows together lose their duplicates.
    pub(super) distinct: usize,
}

/// `None` when `query` is not a set operation. The caller handles WITH, and
/// [`ordered`] comes first.
pub(super) fn queries(query: &Query) -> Result<Option<Union>> {
    if !matches!(query.body.as_ref(), SetExpr::SetOperation { .. }) {
        return Ok(None);
    }
    let mut output = Union::default();
    flatten(&query.body, &mut output)?;
    Ok(Some(output))
}

/// The depth of `body` was bounded when the statement was parsed.
fn flatten(body: &SetExpr, output: &mut Union) -> Result<()> {
    match body {
        SetExpr::SetOperation {
            op: SetOperator::Union,
            set_quantifier:
                quantifier @ (SetQuantifier::All | SetQuantifier::None | SetQuantifier::Distinct),
            left,
            right,
        } => {
            flatten(left, output)?;
            // On the right a union stands in parentheses and stays one query,
            // because its own UNION covers only its own rows.
            output.queries.push(operand(right));
            if !matches!(quantifier, SetQuantifier::All) {
                output.distinct = output.queries.len();
            }
        }
        SetExpr::SetOperation { .. } => {
            return Err(unsupported(
                "set operations other than UNION and UNION ALL are outside relational v1",
            ));
        }
        body => output.queries.push(operand(body)),
    }
    Ok(())
}

fn operand(body: &SetExpr) -> Query {
    match body {
        SetExpr::Query(query) => (**query).clone(),
        body => Query {
            with: None,
            body: Box::new(body.clone()),
            order_by: None,
            limit_clause: None,
            fetch: None,
            locks: Vec::new(),
            for_clause: None,
            settings: None,
            format_clause: None,
            pipe_operators: Vec::new(),
        },
    }
}

/// ORDER BY and LIMIT of a set operation apply to all of its rows and see only
/// its output columns: they become those of `SELECT * FROM (<query>)`.
pub(super) fn ordered(query: &Query) -> Result<Option<Query>> {
    if !matches!(query.body.as_ref(), SetExpr::SetOperation { .. })
        || (query.order_by.is_none() && query.limit_clause.is_none())
    {
        return Ok(None);
    }
    let ParsedRelationalStatement::Sql(statement) =
        parsing::parse_relational_statement("SELECT * FROM (SELECT 1) AS \"UNION ALL\"")?
    else {
        return Err(invalid("invalid UNION ALL"));
    };
    let Statement::Query(mut outer) = *statement else {
        return Err(invalid("invalid UNION ALL"));
    };
    let mut inner = query.clone();
    inner.with = None;
    outer.order_by = inner.order_by.take();
    outer.limit_clause = inner.limit_clause.take();
    if let SetExpr::Select(select) = outer.body.as_mut()
        && let TableFactor::Derived { subquery, .. } = &mut select.from[0].relation
    {
        **subquery = inner;
    }
    Ok(Some(*outer))
}

/// The rows of all queries, under the column names of the first.
pub(super) fn execute(
    state: &RelationalState,
    snapshot: u64,
    union: &Union,
    parameters: &[RelationalValue],
) -> Result<SqlResult> {
    let mut names = Vec::new();
    let mut types = Vec::<Option<RelationalType>>::new();
    let mut output = Vec::new();
    let mut charged = 0;
    let mut seen = HashSet::new();
    for (position, query) in union.queries.iter().enumerate() {
        let SqlResult::Rows {
            columns,
            column_types,
            rows,
        } = execute_query(state, snapshot, query, parameters)?
        else {
            return Err(unsupported("UNION joins read-only SELECT queries"));
        };
        let column_types = item_types(query, column_types);
        let known_types = types.clone();
        if position == 0 {
            (names, types) = (columns, column_types);
        } else {
            if columns.len() != types.len() {
                return Err(invalid(
                    "each UNION query must have the same number of columns",
                ));
            }
            for (known, next) in types.iter_mut().zip(column_types) {
                let Some(next) = next else { continue };
                *known = Some(match known.take() {
                    None => next,
                    Some(known) => scalar::union_type(&known, &next).ok_or_else(|| {
                        invalid(format!(
                            "UNION types {known:?} and {next:?} cannot be matched"
                        ))
                    })?,
                });
            }
        }
        let distinct = position < union.distinct;
        let mut next = rows;
        if distinct && position > 0 && types != known_types {
            // Earlier rows can become equal in the wider type.
            seen.clear();
            charged = 0;
            next.splice(0..0, std::mem::take(&mut output));
        }
        for mut row in next {
            check_sql_cancelled()?;
            if distinct {
                promote(&mut row, &types)?;
                if !seen.insert(distinct_row_key(&row)) {
                    continue;
                }
            }
            if output.len() == MAX_ROWS_PER_RESULT {
                return Err(GaussError::SqlLimitExceeded(format!(
                    "UNION has more than {MAX_ROWS_PER_RESULT} rows; filter or group its queries"
                )));
            }
            charge_result_row(&mut charged, &row)?;
            output.push(row);
        }
    }
    // A later query can widen the type of a column.
    for row in &mut output {
        check_sql_cancelled()?;
        promote(row, &types)?;
    }
    Ok(SqlResult::Rows {
        columns: names,
        column_types: types
            .into_iter()
            .map(|data_type| data_type.unwrap_or(RelationalType::Text))
            .collect(),
        rows: output,
    })
}

/// Gives each value the type of its column; a column without one holds only NULL.
fn promote(row: &mut [RelationalValue], types: &[Option<RelationalType>]) -> Result<()> {
    for (value, data_type) in row.iter_mut().zip(types) {
        let Some(data_type) = data_type else { continue };
        let part = std::mem::replace(value, RelationalValue::Null);
        *value = match (&part, data_type) {
            // A literal such as `1.00`, which was read as a float.
            (RelationalValue::Float(_), RelationalType::Decimal { .. }) => {
                scalar::cast(part, data_type)?
            }
            _ => scalar::promote(part, Some(data_type))?,
        };
    }
    Ok(())
}

/// The column types of one query, `None` for a column that is only `NULL`.
fn item_types(query: &Query, column_types: Vec<RelationalType>) -> Vec<Option<RelationalType>> {
    let items = match query.body.as_ref() {
        SetExpr::Select(select) => select
            .projection
            .iter()
            .map(|item| match item {
                SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => {
                    Some(expr)
                }
                _ => None,
            })
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    let Some(items) = items.filter(|items| items.len() == column_types.len()) else {
        // `*` holds columns, which have a type.
        return column_types.into_iter().map(Some).collect();
    };
    items
        .into_iter()
        .zip(column_types)
        .map(|(expression, data_type)| scalar::union_item_type(expression, data_type))
        .collect()
}
