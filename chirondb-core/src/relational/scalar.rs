//! Row-level scalar expressions: the PostgreSQL text and null-handling
//! functions, `CASE`, arithmetic and boolean comparison over computed operands.
//!
//! The evaluator is shared by query projections, query and mutation
//! predicates, `UPDATE ... SET` assignments and post-aggregate expressions.
//! Each caller supplies a [`ScalarRow`] that resolves the leaves it owns
//! (columns, or finished aggregates); everything above the leaves lives here.
use super::*;
use sqlparser::ast::{CaseWhen, TrimWhereField, UnaryOperator};

/// Resolves the leaf expressions one evaluation context owns.
pub(super) trait ScalarRow {
    /// The type of `expression` when it is a leaf of this context.
    fn leaf_type(&self, expression: &Expr) -> Result<Option<RelationalType>>;
    /// The value of `expression` when it is a leaf of this context.
    fn leaf_value(&self, expression: &Expr) -> Result<Option<RelationalValue>>;
}

/// Leaves are the columns of a query source row; `row` is `None` while planning.
pub(super) struct QueryScalarRow<'a> {
    pub(super) columns: &'a [QueryColumn],
    pub(super) row: Option<&'a [RelationalValue]>,
}

impl ScalarRow for QueryScalarRow<'_> {
    fn leaf_type(&self, expression: &Expr) -> Result<Option<RelationalType>> {
        if !is_column_reference(expression) {
            return Ok(None);
        }
        let index = query_column_index(self.columns, expression)?;
        Ok(Some(self.columns[index].data_type.clone()))
    }

    fn leaf_value(&self, expression: &Expr) -> Result<Option<RelationalValue>> {
        if !is_column_reference(expression) {
            return Ok(None);
        }
        let index = query_column_index(self.columns, expression)?;
        let row = self
            .row
            .ok_or_else(|| invalid("scalar expression needs a row"))?;
        Ok(Some(row[index].clone()))
    }
}

/// Leaves are the columns of one table row (mutation predicates and `UPDATE`
/// assignments); `excluded` is the proposed row inside `ON CONFLICT DO UPDATE`.
pub(super) struct TableScalarRow<'a> {
    pub(super) definition: &'a TableDefinition,
    pub(super) row: &'a [RelationalValue],
    pub(super) excluded: Option<&'a [RelationalValue]>,
}

impl TableScalarRow<'_> {
    fn column(&self, expression: &Expr) -> Result<Option<(UpsertRowSource, usize)>> {
        if !is_column_reference(expression) {
            return Ok(None);
        }
        upsert_column_reference(expression, self.definition).map(Some)
    }
}

impl ScalarRow for TableScalarRow<'_> {
    fn leaf_type(&self, expression: &Expr) -> Result<Option<RelationalType>> {
        Ok(self
            .column(expression)?
            .map(|(_, index)| self.definition.columns[index].data_type.clone()))
    }

    fn leaf_value(&self, expression: &Expr) -> Result<Option<RelationalValue>> {
        let Some((source, index)) = self.column(expression)? else {
            return Ok(None);
        };
        Ok(Some(match source {
            UpsertRowSource::Existing => self.row[index].clone(),
            UpsertRowSource::Excluded => self
                .excluded
                .ok_or_else(|| invalid("EXCLUDED is only available in ON CONFLICT DO UPDATE"))?
                [index]
                .clone(),
        }))
    }
}

fn is_column_reference(expression: &Expr) -> bool {
    matches!(
        expression,
        Expr::Identifier(_) | Expr::CompoundIdentifier(_)
    )
}

fn is_arithmetic(operator: &BinaryOperator) -> bool {
    matches!(
        operator,
        BinaryOperator::Plus
            | BinaryOperator::Minus
            | BinaryOperator::Multiply
            | BinaryOperator::Divide
            | BinaryOperator::Modulo
            | BinaryOperator::StringConcat
    )
}

fn is_comparison(operator: &BinaryOperator) -> bool {
    matches!(
        operator,
        BinaryOperator::Eq
            | BinaryOperator::NotEq
            | BinaryOperator::Lt
            | BinaryOperator::LtEq
            | BinaryOperator::Gt
            | BinaryOperator::GtEq
    )
}

/// True when `expression` computes a value rather than naming a column, a
/// literal or a parameter: a scalar function, `CASE`, `SUBSTRING`, `TRIM` or
/// arithmetic. Aggregates and `RECORD_REF` keep their own paths.
pub(super) fn is_computed(expression: &Expr) -> bool {
    match expression {
        Expr::Function(function) => {
            let name = function.name.to_string().to_ascii_lowercase();
            !matches!(
                name.as_str(),
                "record_ref" | "count" | "sum" | "avg" | "min" | "max"
            )
        }
        Expr::Case { .. } | Expr::Substring { .. } | Expr::Trim { .. } => true,
        Expr::BinaryOp { op, .. } => is_arithmetic(op),
        Expr::Nested(inner) => is_computed(inner),
        _ => false,
    }
}

/// True when a predicate needs the scalar evaluator: one of its direct
/// operands is computed (`lower(name) = $1`, `n + 1 > 3`, `x LIKE '%' || $1`).
pub(super) fn is_computed_predicate(expression: &Expr) -> bool {
    match expression {
        Expr::BinaryOp { left, op, right } if is_comparison(op) => {
            is_computed(left) || is_computed(right)
        }
        Expr::Like {
            expr,
            pattern,
            escape_char,
            ..
        }
        | Expr::ILike {
            expr,
            pattern,
            escape_char,
            ..
        } => {
            is_computed(expr)
                || is_computed(pattern)
                || escape_char.as_deref().is_some_and(is_computed)
        }
        Expr::In {
            expr,
            target: InTarget::List(list),
            global: false,
            ..
        } => is_computed(expr) || list.iter().any(is_computed),
        Expr::Between {
            expr, low, high, ..
        } => is_computed(expr) || is_computed(low) || is_computed(high),
        Expr::IsNull(expr) | Expr::IsNotNull(expr) => is_computed(expr),
        other => is_computed(other),
    }
}

/// Evaluates a predicate through the scalar evaluator; NULL stays unknown.
pub(super) fn predicate(
    expression: &Expr,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<Option<bool>> {
    match value(expression, Some(&RelationalType::Boolean), row, parameters)? {
        RelationalValue::Boolean(value) => Ok(Some(value)),
        RelationalValue::Null => Ok(None),
        _ => Err(invalid("predicate expression must be BOOLEAN")),
    }
}

/// Assigns a computed value to a column of type `expected`.
pub(super) fn assign(value: RelationalValue, expected: &RelationalType) -> Result<RelationalValue> {
    let value = match (value, expected) {
        (RelationalValue::Integer(value), RelationalType::Real | RelationalType::Float) => {
            RelationalValue::Float(value as f64)
        }
        (value, _) => value,
    };
    validate_value(expected, &value)?;
    Ok(value)
}

fn parameter(placeholder: &str, parameters: &[RelationalValue]) -> Result<Option<RelationalValue>> {
    let Some(number) = placeholder.strip_prefix('$') else {
        return Ok(None);
    };
    Ok(number
        .parse::<usize>()
        .ok()
        .and_then(|number| number.checked_sub(1))
        .and_then(|index| parameters.get(index))
        .cloned())
}

fn value_type(value: &RelationalValue) -> Option<RelationalType> {
    Some(match value {
        RelationalValue::Null => return None,
        RelationalValue::Boolean(_) => RelationalType::Boolean,
        RelationalValue::Integer(_) => RelationalType::BigInt,
        RelationalValue::Float(_) => RelationalType::Float,
        RelationalValue::Text(_) => RelationalType::Text,
        RelationalValue::Bytes(_) => RelationalType::Bytea,
        RelationalValue::Date(_) => RelationalType::Date,
        RelationalValue::TimestampUtc(_) => RelationalType::TimestampUtc,
        RelationalValue::Uuid(_) => RelationalType::Uuid,
        RelationalValue::Json(_) => RelationalType::Jsonb,
        RelationalValue::Decimal(_)
        | RelationalValue::Vector(_)
        | RelationalValue::RecordRef(_) => return None,
    })
}

fn is_integer_type(data_type: &RelationalType) -> bool {
    matches!(
        data_type,
        RelationalType::SmallInt | RelationalType::Integer | RelationalType::BigInt
    )
}

fn is_float_type(data_type: &RelationalType) -> bool {
    matches!(data_type, RelationalType::Real | RelationalType::Float)
}

fn function_name(function: &sqlparser::ast::Function) -> String {
    function.name.to_string().to_ascii_lowercase()
}

fn function_arguments(function: &sqlparser::ast::Function) -> Result<Vec<&Expr>> {
    let name = function_name(function);
    if function.uses_odbc_syntax
        || !matches!(function.parameters, FunctionArguments::None)
        || function.filter.is_some()
        || function.null_treatment.is_some()
        || function.over.is_some()
        || !function.within_group.is_empty()
    {
        return Err(unsupported(format!(
            "{name}: FILTER, OVER, null treatment and WITHIN GROUP are outside relational v1"
        )));
    }
    match &function.args {
        FunctionArguments::None => Ok(Vec::new()),
        FunctionArguments::List(list) => {
            if list.duplicate_treatment.is_some() || !list.clauses.is_empty() {
                return Err(unsupported(format!(
                    "{name}: DISTINCT and argument clauses are outside relational v1"
                )));
            }
            list.args
                .iter()
                .map(|argument| match argument {
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(expression)) => Ok(expression),
                    _ => Err(invalid(format!(
                        "{name} arguments must be positional expressions"
                    ))),
                })
                .collect()
        }
        FunctionArguments::Subquery(_) => Err(unsupported(format!(
            "{name} with a subquery argument is outside relational v1"
        ))),
    }
}

fn require_arity(name: &str, arguments: &[&Expr], low: usize, high: usize) -> Result<()> {
    if (low..=high).contains(&arguments.len()) {
        Ok(())
    } else if low == high {
        Err(invalid(format!("{name} requires {low} argument(s)")))
    } else {
        Err(invalid(format!(
            "{name} requires {low} to {high} arguments"
        )))
    }
}

/// The first known type among `expressions`.
fn common_type<'a>(
    expressions: impl IntoIterator<Item = &'a Expr>,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<Option<RelationalType>> {
    let mut floating = false;
    let mut found = None;
    for expression in expressions {
        if let Some(data_type) = scalar_type(expression, row, parameters)? {
            floating |= is_float_type(&data_type);
            found.get_or_insert(data_type);
        }
    }
    Ok(match found {
        Some(data_type) if floating && is_integer_type(&data_type) => Some(RelationalType::Float),
        other => other,
    })
}

/// The static type of `expression`; `None` when only NULL literals decide it.
pub(super) fn scalar_type(
    expression: &Expr,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<Option<RelationalType>> {
    if let Some(data_type) = row.leaf_type(expression)? {
        return Ok(Some(data_type));
    }
    Ok(match expression {
        Expr::Value(value) => match &value.value {
            Value::Null => None,
            Value::Boolean(_) => Some(RelationalType::Boolean),
            Value::Number(number, _) => Some(if number.parse::<i64>().is_ok() {
                RelationalType::BigInt
            } else {
                RelationalType::Float
            }),
            Value::SingleQuotedString(_) => Some(RelationalType::Text),
            Value::Placeholder(placeholder) => parameter(placeholder, parameters)?
                .as_ref()
                .and_then(value_type),
            _ => return Err(unsupported("literal is outside relational v1")),
        },
        Expr::Nested(inner) => scalar_type(inner, row, parameters)?,
        Expr::UnaryOp {
            op: UnaryOperator::Minus | UnaryOperator::Plus,
            expr,
        } => scalar_type(expr, row, parameters)?,
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            ..
        }
        | Expr::IsNull(_)
        | Expr::IsNotNull(_)
        | Expr::Like { .. }
        | Expr::ILike { .. }
        | Expr::In {
            target: InTarget::List(_),
            global: false,
            ..
        }
        | Expr::Between { .. } => Some(RelationalType::Boolean),
        Expr::BinaryOp { op, .. }
            if is_comparison(op) || matches!(op, BinaryOperator::And | BinaryOperator::Or) =>
        {
            Some(RelationalType::Boolean)
        }
        Expr::BinaryOp {
            op: BinaryOperator::StringConcat,
            ..
        } => Some(RelationalType::Text),
        Expr::BinaryOp { left, op, right } if is_arithmetic(op) => {
            match common_type([&**left, &**right], row, parameters)? {
                Some(data_type) if is_integer_type(&data_type) => Some(RelationalType::BigInt),
                other => other,
            }
        }
        Expr::Case {
            conditions,
            else_result,
            ..
        } => common_type(
            conditions
                .iter()
                .map(|when| &when.result)
                .chain(else_result.as_deref()),
            row,
            parameters,
        )?,
        Expr::Substring { .. } | Expr::Trim { .. } => Some(RelationalType::Text),
        Expr::Function(function) => {
            let name = function_name(function);
            let arguments = function_arguments(function)?;
            match name.as_str() {
                "lower" | "upper" | "btrim" | "ltrim" | "rtrim" | "trim" | "substr"
                | "substring" | "replace" | "concat" | "left" | "right" => {
                    Some(RelationalType::Text)
                }
                "length" | "char_length" | "character_length" | "octet_length" => {
                    Some(RelationalType::BigInt)
                }
                "abs" => common_type(arguments.iter().copied().take(1), row, parameters)?,
                "time_bucket" => Some(RelationalType::TimestampUtc),
                "coalesce" | "nullif" | "greatest" | "least" => {
                    common_type(arguments.iter().copied(), row, parameters)?
                }
                _ => {
                    return Err(unsupported(format!(
                        "function {name} is outside relational v1"
                    )));
                }
            }
        }
        _ => {
            return Err(unsupported(
                "expression is outside the scalar relational v1 subset",
            ));
        }
    })
}

/// Evaluates `expression` for one row. `hint` types bare literals that have
/// no other operand to take a type from.
pub(super) fn value(
    expression: &Expr,
    hint: Option<&RelationalType>,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<RelationalValue> {
    check_sql_cancelled_hot()?;
    if let Some(value) = row.leaf_value(expression)? {
        return Ok(value);
    }
    match expression {
        Expr::Value(literal) => {
            if let Value::Placeholder(placeholder) = &literal.value
                && hint.is_none()
            {
                return parameter(placeholder, parameters)?
                    .ok_or_else(|| invalid(format!("missing parameter for {placeholder}")));
            }
            let fallback = scalar_type(expression, row, parameters)?;
            match hint.or(fallback.as_ref()) {
                Some(data_type) => {
                    let mut cursor = 0;
                    expression_value(expression, data_type, parameters, &mut cursor)
                }
                None => Ok(RelationalValue::Null),
            }
        }
        Expr::Nested(inner) => value(inner, hint, row, parameters),
        Expr::UnaryOp { op, expr } => match op {
            UnaryOperator::Not => Ok(match truth(value(expr, None, row, parameters)?)? {
                Some(value) => RelationalValue::Boolean(!value),
                None => RelationalValue::Null,
            }),
            UnaryOperator::Plus => value(expr, hint, row, parameters),
            UnaryOperator::Minus => match value(expr, hint, row, parameters)? {
                RelationalValue::Null => Ok(RelationalValue::Null),
                RelationalValue::Integer(value) => value
                    .checked_neg()
                    .map(RelationalValue::Integer)
                    .ok_or_else(|| invalid("integer negation overflow")),
                RelationalValue::Float(value) => Ok(RelationalValue::Float(-value)),
                _ => Err(invalid("unary minus requires a number")),
            },
            _ => Err(unsupported("unary operator is outside relational v1")),
        },
        Expr::IsNull(inner) => Ok(RelationalValue::Boolean(matches!(
            value(inner, None, row, parameters)?,
            RelationalValue::Null
        ))),
        Expr::IsNotNull(inner) => Ok(RelationalValue::Boolean(!matches!(
            value(inner, None, row, parameters)?,
            RelationalValue::Null
        ))),
        Expr::BinaryOp { left, op, right } => match op {
            BinaryOperator::And | BinaryOperator::Or => {
                let left = truth(value(left, None, row, parameters)?)?;
                let right = truth(value(right, None, row, parameters)?)?;
                Ok(boolean(if *op == BinaryOperator::And {
                    sql_and(left, right)
                } else {
                    sql_or(left, right)
                }))
            }
            op if is_comparison(op) => {
                let (left, right) = operands(left, right, row, parameters)?;
                if matches!(left, RelationalValue::Null) || matches!(right, RelationalValue::Null) {
                    return Ok(RelationalValue::Null);
                }
                let (left, right) = widen(left, right);
                compare_predicate(&left, &right, op).map(RelationalValue::Boolean)
            }
            BinaryOperator::StringConcat => {
                let left = value(left, Some(&RelationalType::Text), row, parameters)?;
                let right = value(right, Some(&RelationalType::Text), row, parameters)?;
                match (text(left)?, text(right)?) {
                    (Some(left), Some(right)) => Ok(RelationalValue::Text(left + &right)),
                    _ => Ok(RelationalValue::Null),
                }
            }
            op if is_arithmetic(op) => {
                let (left, right) = operands(left, right, row, parameters)?;
                let (left, right) = widen(left, right);
                upsert_binary_value(left, op, right)
            }
            _ => Err(unsupported("binary operator is outside relational v1")),
        },
        Expr::Like {
            negated,
            any: false,
            expr,
            pattern,
            escape_char,
        }
        | Expr::ILike {
            negated,
            any: false,
            expr,
            pattern,
            escape_char,
        } => {
            let subject = value(expr, Some(&RelationalType::Text), row, parameters)?;
            let pattern = value(pattern, Some(&RelationalType::Text), row, parameters)?;
            let escape = escape_char
                .as_deref()
                .map(|escape| value(escape, Some(&RelationalType::Text), row, parameters))
                .transpose()?;
            Ok(boolean(like_values(
                &subject,
                &pattern,
                escape.as_ref(),
                matches!(expression, Expr::ILike { .. }),
                *negated,
            )?))
        }
        Expr::In {
            expr,
            target: InTarget::List(list),
            negated,
            global: false,
        } => {
            let data_type =
                common_type(std::iter::once(&**expr).chain(list.iter()), row, parameters)?;
            let subject = value(expr, data_type.as_ref(), row, parameters)?;
            let candidates = list
                .iter()
                .map(|candidate| value(candidate, data_type.as_ref(), row, parameters))
                .collect::<Result<Vec<_>>>()?;
            let (subject, candidates) = widen_list(subject, candidates);
            Ok(boolean(in_list_predicate(&subject, &candidates, *negated)))
        }
        Expr::Between {
            expr,
            negated,
            low,
            high,
        } => {
            let data_type = common_type([&**expr, &**low, &**high], row, parameters)?;
            let subject = value(expr, data_type.as_ref(), row, parameters)?;
            let low = value(low, data_type.as_ref(), row, parameters)?;
            let high = value(high, data_type.as_ref(), row, parameters)?;
            let (subject, bounds) = widen_list(subject, vec![low, high]);
            Ok(boolean(between_predicate(
                &subject, &bounds[0], &bounds[1], *negated,
            )))
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => case_value(
            operand.as_deref(),
            conditions,
            else_result.as_deref(),
            hint,
            row,
            parameters,
        ),
        Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => substring(
            value(expr, Some(&RelationalType::Text), row, parameters)?,
            substring_from
                .as_deref()
                .map(|start| value(start, Some(&RelationalType::BigInt), row, parameters))
                .transpose()?,
            substring_for
                .as_deref()
                .map(|length| value(length, Some(&RelationalType::BigInt), row, parameters))
                .transpose()?,
        ),
        Expr::Trim {
            trim_where,
            trim_what,
            expr,
            trim_characters,
        } => {
            if trim_characters.is_some() {
                return Err(unsupported(
                    "TRIM character lists are outside relational v1",
                ));
            }
            let subject = value(expr, Some(&RelationalType::Text), row, parameters)?;
            let characters = trim_what
                .as_deref()
                .map(|what| value(what, Some(&RelationalType::Text), row, parameters))
                .transpose()?;
            trim(
                subject,
                characters,
                trim_where.as_ref().unwrap_or(&TrimWhereField::Both),
            )
        }
        Expr::Function(function) => function_value(function, hint, row, parameters),
        _ => Err(unsupported(
            "expression is outside the scalar relational v1 subset",
        )),
    }
}

fn boolean(value: Option<bool>) -> RelationalValue {
    value.map_or(RelationalValue::Null, RelationalValue::Boolean)
}

fn truth(value: RelationalValue) -> Result<Option<bool>> {
    match value {
        RelationalValue::Boolean(value) => Ok(Some(value)),
        RelationalValue::Null => Ok(None),
        _ => Err(invalid("boolean operator requires BOOLEAN operands")),
    }
}

fn text(value: RelationalValue) -> Result<Option<String>> {
    match value {
        RelationalValue::Null => Ok(None),
        RelationalValue::Text(value) => Ok(Some(value)),
        RelationalValue::Integer(value) => Ok(Some(value.to_string())),
        RelationalValue::Float(value) => Ok(Some(value.to_string())),
        RelationalValue::Decimal(value) => Ok(Some(value)),
        RelationalValue::Boolean(value) => Ok(Some(if value { "true" } else { "false" }.into())),
        RelationalValue::Uuid(value) => Ok(Some(value.to_string())),
        RelationalValue::Date(value) | RelationalValue::TimestampUtc(value) => Ok(Some(value)),
        _ => Err(invalid("text operator requires a scalar operand")),
    }
}

fn integer(value: RelationalValue, name: &str) -> Result<Option<i64>> {
    match value {
        RelationalValue::Null => Ok(None),
        RelationalValue::Integer(value) => Ok(Some(value)),
        _ => Err(invalid(format!("{name} requires an integer"))),
    }
}

/// Evaluates two operands, typing each literal from the other side.
fn operands(
    left: &Expr,
    right: &Expr,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<(RelationalValue, RelationalValue)> {
    let left_type = scalar_type(left, row, parameters)?;
    let right_type = scalar_type(right, row, parameters)?;
    let left_hint = left_type.clone().or_else(|| right_type.clone());
    let right_hint = right_type.or(left_type);
    Ok((
        value(left, left_hint.as_ref(), row, parameters)?,
        value(right, right_hint.as_ref(), row, parameters)?,
    ))
}

/// Integer meets float as float, like PostgreSQL's numeric promotion.
fn widen(left: RelationalValue, right: RelationalValue) -> (RelationalValue, RelationalValue) {
    match (left, right) {
        (RelationalValue::Integer(left), RelationalValue::Float(right)) => (
            RelationalValue::Float(left as f64),
            RelationalValue::Float(right),
        ),
        (RelationalValue::Float(left), RelationalValue::Integer(right)) => (
            RelationalValue::Float(left),
            RelationalValue::Float(right as f64),
        ),
        pair => pair,
    }
}

fn widen_list(
    subject: RelationalValue,
    candidates: Vec<RelationalValue>,
) -> (RelationalValue, Vec<RelationalValue>) {
    let floating = matches!(subject, RelationalValue::Float(_))
        || candidates
            .iter()
            .any(|candidate| matches!(candidate, RelationalValue::Float(_)));
    if !floating {
        return (subject, candidates);
    }
    let promote = |value: RelationalValue| match value {
        RelationalValue::Integer(value) => RelationalValue::Float(value as f64),
        other => other,
    };
    (
        promote(subject),
        candidates.into_iter().map(promote).collect(),
    )
}

fn case_value(
    operand: Option<&Expr>,
    conditions: &[CaseWhen],
    else_result: Option<&Expr>,
    hint: Option<&RelationalType>,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<RelationalValue> {
    let result_type = common_type(
        conditions
            .iter()
            .map(|when| &when.result)
            .chain(else_result),
        row,
        parameters,
    )?
    .or_else(|| hint.cloned());
    let subject = match operand {
        Some(operand) => {
            let data_type = common_type(
                std::iter::once(operand).chain(conditions.iter().map(|when| &when.condition)),
                row,
                parameters,
            )?;
            Some((
                value(operand, data_type.as_ref(), row, parameters)?,
                data_type,
            ))
        }
        None => None,
    };
    for when in conditions {
        let matched = match &subject {
            Some((subject, data_type)) => {
                let candidate = value(&when.condition, data_type.as_ref(), row, parameters)?;
                let (subject, candidate) = widen(subject.clone(), candidate);
                compare_values(&subject, &candidate) == Some(Ordering::Equal)
            }
            None => {
                truth(value(
                    &when.condition,
                    Some(&RelationalType::Boolean),
                    row,
                    parameters,
                )?)? == Some(true)
            }
        };
        if matched {
            return result(&when.result, result_type.as_ref(), row, parameters);
        }
    }
    match else_result {
        Some(else_result) => result(else_result, result_type.as_ref(), row, parameters),
        None => Ok(RelationalValue::Null),
    }
}

/// A branch result promoted to the branches' common type.
fn result(
    expression: &Expr,
    data_type: Option<&RelationalType>,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<RelationalValue> {
    let output = value(expression, data_type, row, parameters)?;
    Ok(match (output, data_type) {
        (RelationalValue::Integer(value), Some(data_type)) if is_float_type(data_type) => {
            RelationalValue::Float(value as f64)
        }
        (output, _) => output,
    })
}

/// PostgreSQL `substring(text, start [, count])`: 1-based, and a start
/// before the first character shortens the window instead of shifting it.
fn substring(
    subject: RelationalValue,
    start: Option<RelationalValue>,
    count: Option<RelationalValue>,
) -> Result<RelationalValue> {
    let Some(subject) = text(subject)? else {
        return Ok(RelationalValue::Null);
    };
    let start = match start {
        Some(start) => match integer(start, "substring start")? {
            Some(start) => start,
            None => return Ok(RelationalValue::Null),
        },
        None => 1,
    };
    let end = match count {
        Some(count) => match integer(count, "substring length")? {
            Some(count) if count < 0 => {
                return Err(invalid("negative substring length not allowed"));
            }
            Some(count) => Some(start.saturating_add(count)),
            None => return Ok(RelationalValue::Null),
        },
        None => None,
    };
    let begin = start.max(1);
    let output = subject
        .chars()
        .enumerate()
        .filter(|(index, _)| {
            let position = *index as i64 + 1;
            position >= begin && end.is_none_or(|end| position < end)
        })
        .map(|(_, character)| character)
        .collect();
    Ok(RelationalValue::Text(output))
}

fn trim(
    subject: RelationalValue,
    characters: Option<RelationalValue>,
    side: &TrimWhereField,
) -> Result<RelationalValue> {
    let Some(subject) = text(subject)? else {
        return Ok(RelationalValue::Null);
    };
    let characters = match characters {
        Some(characters) => match text(characters)? {
            Some(characters) => characters,
            None => return Ok(RelationalValue::Null),
        },
        None => " ".to_string(),
    };
    let set = |character: char| characters.contains(character);
    Ok(RelationalValue::Text(
        match side {
            TrimWhereField::Both => subject.trim_matches(set),
            TrimWhereField::Leading => subject.trim_start_matches(set),
            TrimWhereField::Trailing => subject.trim_end_matches(set),
        }
        .to_string(),
    ))
}

fn function_value(
    function: &sqlparser::ast::Function,
    hint: Option<&RelationalType>,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<RelationalValue> {
    let name = function_name(function);
    let arguments = function_arguments(function)?;
    let text_argument = |index: usize| -> Result<Option<String>> {
        text(value(
            arguments[index],
            Some(&RelationalType::Text),
            row,
            parameters,
        )?)
    };
    let integer_argument = |index: usize| -> Result<RelationalValue> {
        value(
            arguments[index],
            Some(&RelationalType::BigInt),
            row,
            parameters,
        )
    };
    match name.as_str() {
        "lower" | "upper" => {
            require_arity(&name, &arguments, 1, 1)?;
            Ok(match text_argument(0)? {
                Some(text) if name == "lower" => RelationalValue::Text(text.to_lowercase()),
                Some(text) => RelationalValue::Text(text.to_uppercase()),
                None => RelationalValue::Null,
            })
        }
        "length" | "char_length" | "character_length" => {
            require_arity(&name, &arguments, 1, 1)?;
            Ok(match text_argument(0)? {
                Some(text) => RelationalValue::Integer(text.chars().count() as i64),
                None => RelationalValue::Null,
            })
        }
        "octet_length" => {
            require_arity(&name, &arguments, 1, 1)?;
            Ok(
                match value(arguments[0], Some(&RelationalType::Text), row, parameters)? {
                    RelationalValue::Null => RelationalValue::Null,
                    RelationalValue::Bytes(bytes) => RelationalValue::Integer(bytes.len() as i64),
                    other => {
                        RelationalValue::Integer(text(other)?.map_or(0, |text| text.len()) as i64)
                    }
                },
            )
        }
        "substr" | "substring" => {
            require_arity(&name, &arguments, 2, 3)?;
            substring(
                value(arguments[0], Some(&RelationalType::Text), row, parameters)?,
                Some(integer_argument(1)?),
                arguments.get(2).map(|_| integer_argument(2)).transpose()?,
            )
        }
        "left" | "right" => {
            require_arity(&name, &arguments, 2, 2)?;
            let (Some(subject), Some(count)) =
                (text_argument(0)?, integer(integer_argument(1)?, &name)?)
            else {
                return Ok(RelationalValue::Null);
            };
            let characters = subject.chars().collect::<Vec<_>>();
            let length = characters.len() as i64;
            let keep = if count < 0 {
                (length + count).max(0)
            } else {
                count.min(length)
            } as usize;
            Ok(RelationalValue::Text(if name == "left" {
                characters[..keep].iter().collect()
            } else {
                characters[characters.len() - keep..].iter().collect()
            }))
        }
        "btrim" | "ltrim" | "rtrim" | "trim" => {
            require_arity(&name, &arguments, 1, 2)?;
            let characters = arguments
                .get(1)
                .map(|argument| value(argument, Some(&RelationalType::Text), row, parameters))
                .transpose()?;
            trim(
                value(arguments[0], Some(&RelationalType::Text), row, parameters)?,
                characters,
                match name.as_str() {
                    "ltrim" => &TrimWhereField::Leading,
                    "rtrim" => &TrimWhereField::Trailing,
                    _ => &TrimWhereField::Both,
                },
            )
        }
        "replace" => {
            require_arity(&name, &arguments, 3, 3)?;
            Ok(
                match (text_argument(0)?, text_argument(1)?, text_argument(2)?) {
                    (Some(subject), Some(from), Some(to)) if !from.is_empty() => {
                        RelationalValue::Text(subject.replace(&from, &to))
                    }
                    (Some(subject), Some(_), Some(_)) => RelationalValue::Text(subject),
                    _ => RelationalValue::Null,
                },
            )
        }
        "concat" => {
            let mut output = String::new();
            for index in 0..arguments.len() {
                if let Some(part) = text_argument(index)? {
                    output.push_str(&part);
                }
            }
            Ok(RelationalValue::Text(output))
        }
        "abs" => {
            require_arity(&name, &arguments, 1, 1)?;
            match value(arguments[0], hint, row, parameters)? {
                RelationalValue::Null => Ok(RelationalValue::Null),
                RelationalValue::Integer(value) => value
                    .checked_abs()
                    .map(RelationalValue::Integer)
                    .ok_or_else(|| invalid("integer absolute value overflow")),
                RelationalValue::Float(value) => Ok(RelationalValue::Float(value.abs())),
                _ => Err(invalid("abs requires a number")),
            }
        }
        "time_bucket" => {
            require_arity(&name, &arguments, 2, 2)?;
            let width = text_argument(0)?;
            let timestamp = value(
                arguments[1],
                Some(&RelationalType::TimestampUtc),
                row,
                parameters,
            )?;
            match (width, timestamp) {
                (None, _) | (_, RelationalValue::Null) => Ok(RelationalValue::Null),
                (Some(width), RelationalValue::TimestampUtc(timestamp)) => {
                    time_bucket(&width, &timestamp).map(RelationalValue::TimestampUtc)
                }
                _ => Err(invalid("time_bucket requires a timestamp")),
            }
        }
        "coalesce" | "greatest" | "least" | "nullif" => {
            if name == "nullif" {
                require_arity(&name, &arguments, 2, 2)?;
            } else if arguments.is_empty() {
                return Err(invalid(format!("{name} requires at least one argument")));
            }
            let data_type =
                common_type(arguments.iter().copied(), row, parameters)?.or_else(|| hint.cloned());
            let promote = |value: RelationalValue| match (value, data_type.as_ref()) {
                (RelationalValue::Integer(value), Some(data_type)) if is_float_type(data_type) => {
                    RelationalValue::Float(value as f64)
                }
                (value, _) => value,
            };
            let evaluate = |index: usize| -> Result<RelationalValue> {
                Ok(promote(value(
                    arguments[index],
                    data_type.as_ref(),
                    row,
                    parameters,
                )?))
            };
            match name.as_str() {
                "coalesce" => {
                    for index in 0..arguments.len() {
                        let candidate = evaluate(index)?;
                        if !matches!(candidate, RelationalValue::Null) {
                            return Ok(candidate);
                        }
                    }
                    Ok(RelationalValue::Null)
                }
                "nullif" => {
                    let first = evaluate(0)?;
                    let second = evaluate(1)?;
                    Ok(
                        if compare_values(&first, &second) == Some(Ordering::Equal) {
                            RelationalValue::Null
                        } else {
                            first
                        },
                    )
                }
                _ => {
                    let mut best: Option<RelationalValue> = None;
                    for index in 0..arguments.len() {
                        let candidate = evaluate(index)?;
                        if matches!(candidate, RelationalValue::Null) {
                            continue;
                        }
                        let replace = match &best {
                            None => true,
                            Some(current) => {
                                let ordering =
                                    compare_values(&candidate, current).ok_or_else(|| {
                                        invalid(format!("{name} arguments must share one type"))
                                    })?;
                                if name == "greatest" {
                                    ordering == Ordering::Greater
                                } else {
                                    ordering == Ordering::Less
                                }
                            }
                        };
                        if replace {
                            best = Some(candidate);
                        }
                    }
                    Ok(best.unwrap_or(RelationalValue::Null))
                }
            }
        }
        _ => Err(unsupported(format!(
            "function {name} is outside relational v1"
        ))),
    }
}

/// TimescaleDB's `time_bucket(width, ts)`: the start of the `width`-wide
/// bucket containing `ts`, with buckets aligned to TimescaleDB's default
/// origin, Monday 2000-01-03 00:00 UTC.
// ponytail: fixed-width units only; month/year widths need calendar math.
pub(super) fn time_bucket(width: &str, timestamp: &str) -> Result<String> {
    const ORIGIN_NANOS: i128 = 946_857_600 * 1_000_000_000;
    let mut tokens = width.split_whitespace();
    let mut width_nanos = 0_i128;
    while let Some(amount) = tokens.next() {
        let amount = amount
            .parse::<i64>()
            .map_err(|_| invalid(format!("time_bucket width {width:?} is invalid")))?;
        let unit = match tokens.next().map(str::to_ascii_lowercase).as_deref() {
            Some("microsecond" | "microseconds" | "us") => 1_000,
            Some("millisecond" | "milliseconds" | "ms") => 1_000_000,
            Some("second" | "seconds" | "sec" | "secs" | "s") => 1_000_000_000,
            Some("minute" | "minutes" | "min" | "mins") => 60_000_000_000,
            Some("hour" | "hours" | "h") => 3_600_000_000_000,
            Some("day" | "days" | "d") => 86_400_000_000_000,
            Some("week" | "weeks" | "w") => 604_800_000_000_000,
            _ => {
                return Err(unsupported(format!(
                    "time_bucket width {width:?} must use fixed units (microseconds through weeks)"
                )));
            }
        };
        width_nanos += i128::from(amount) * unit;
    }
    if width_nanos <= 0 {
        return Err(invalid("time_bucket width must be positive"));
    }
    let parsed = chrono::DateTime::parse_from_rfc3339(timestamp)
        .map_err(|_| invalid("timestamp must be valid RFC 3339"))?;
    let nanos = i128::from(parsed.timestamp()) * 1_000_000_000
        + i128::from(parsed.timestamp_subsec_nanos());
    let bucket = ORIGIN_NANOS + (nanos - ORIGIN_NANOS).div_euclid(width_nanos) * width_nanos;
    let seconds = i64::try_from(bucket.div_euclid(1_000_000_000))
        .map_err(|_| invalid("time_bucket result is out of range"))?;
    let subsecond = bucket.rem_euclid(1_000_000_000) as u32;
    chrono::DateTime::from_timestamp(seconds, subsecond)
        .map(|bucket| bucket.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
        .ok_or_else(|| invalid("time_bucket result is out of range"))
}

/// The direct operands of an expression the scalar evaluator understands.
pub(super) fn children(expression: &Expr) -> Vec<&Expr> {
    match expression {
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner) => vec![inner],
        Expr::BinaryOp { left, right, .. } => vec![left, right],
        Expr::Like {
            expr,
            pattern,
            escape_char,
            ..
        }
        | Expr::ILike {
            expr,
            pattern,
            escape_char,
            ..
        } => {
            let mut output = vec![&**expr, &**pattern];
            output.extend(escape_char.as_deref());
            output
        }
        Expr::In {
            expr,
            target: InTarget::List(list),
            global: false,
            ..
        } => std::iter::once(&**expr).chain(list.iter()).collect(),
        Expr::Between {
            expr, low, high, ..
        } => vec![expr, low, high],
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => operand
            .as_deref()
            .into_iter()
            .chain(
                conditions
                    .iter()
                    .flat_map(|when| [&when.condition, &when.result]),
            )
            .chain(else_result.as_deref())
            .collect(),
        Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => std::iter::once(&**expr)
            .chain(substring_from.as_deref())
            .chain(substring_for.as_deref())
            .collect(),
        Expr::Trim {
            expr, trim_what, ..
        } => std::iter::once(&**expr)
            .chain(trim_what.as_deref())
            .collect(),
        Expr::Function(function) => match &function.args {
            FunctionArguments::List(list) => list
                .args
                .iter()
                .filter_map(|argument| match argument {
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(expression)) => Some(expression),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}
