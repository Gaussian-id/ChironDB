//! Row-level scalar expressions: the PostgreSQL text and null-handling
//! functions, `CASE`, arithmetic and boolean comparison over computed operands.
//!
//! The evaluator is shared by query projections, query and mutation
//! predicates, `UPDATE ... SET` assignments and post-aggregate expressions.
//! Each caller supplies a [`ScalarRow`] that resolves the leaves it owns
//! (columns, or finished aggregates); everything above the leaves lives here.
use super::*;
use decimal::Rounding;
use sqlparser::ast::{CaseWhen, CeilFloorKind, DateTimeField, TrimWhereField, UnaryOperator};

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
/// literal or a parameter: a scalar function, `CASE`, `SUBSTRING`, `TRIM`, a
/// cast or arithmetic. Aggregates and `RECORD_REF` keep their own paths, and a
/// cast literal stays a literal so that it can still probe an index.
pub(super) fn is_computed(expression: &Expr) -> bool {
    match expression {
        Expr::Function(function) => {
            !is_aggregate_name(expression)
                && !function.name.to_string().eq_ignore_ascii_case("record_ref")
        }
        Expr::Case { .. }
        | Expr::Substring { .. }
        | Expr::Trim { .. }
        | Expr::Extract { .. }
        | Expr::Ceil { .. }
        | Expr::Floor { .. }
        | Expr::Position { .. } => true,
        Expr::Cast { expr, .. } => !is_constant(expr),
        Expr::BinaryOp { op, .. } => is_arithmetic(op),
        Expr::Nested(inner) => is_computed(inner),
        _ => false,
    }
}

/// A literal or parameter, with any signs and casts around it.
fn is_constant(expression: &Expr) -> bool {
    match expression {
        Expr::Value(_) => true,
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::Cast { expr: inner, .. } => is_constant(inner),
        _ => false,
    }
}

/// A bare string literal takes its type from the operands around it.
fn is_string_literal(expression: &Expr) -> bool {
    matches!(expression, Expr::Value(value) if matches!(value.value, Value::SingleQuotedString(_)))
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
    let value = promote(value, Some(expected))?;
    validate_value(expected, &value)?;
    Ok(value)
}

pub(super) fn parameter(
    placeholder: &str,
    parameters: &[RelationalValue],
) -> Result<Option<RelationalValue>> {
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

pub(super) fn value_type(value: &RelationalValue) -> Option<RelationalType> {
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
        RelationalValue::Decimal(value) => {
            decimal_type(decimal::Decimal::parse(value).ok()?.scale())
        }
        RelationalValue::Vector(_) | RelationalValue::RecordRef(_) => return None,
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

fn decimal_type(scale: u8) -> RelationalType {
    RelationalType::Decimal {
        precision: decimal::MAX_DIGITS,
        scale,
    }
}

/// Fractional digits of an exact numeric type.
fn numeric_scale(data_type: &RelationalType) -> Option<u8> {
    match data_type {
        RelationalType::Decimal { scale, .. } => Some(*scale),
        _ if is_integer_type(data_type) => Some(0),
        _ => None,
    }
}

/// The scale of a number written with a decimal point (`1.00`), which joins
/// NUMERIC operands exactly and is a float among other operands.
fn literal_scale(expression: &Expr) -> Option<u8> {
    match expression {
        Expr::Nested(inner)
        | Expr::UnaryOp {
            op: UnaryOperator::Minus | UnaryOperator::Plus,
            expr: inner,
        } => literal_scale(inner),
        Expr::Value(value) => match &value.value {
            Value::Number(number, _) => decimal::Decimal::parse(number).ok().map(|n| n.scale()),
            _ => None,
        },
        _ => None,
    }
}

/// What `expression`, a select-list item of type `data_type`, brings to a
/// UNION ALL: a bare NULL has no type, and `1.00` is exact, as in PostgreSQL.
pub(super) fn union_item_type(
    expression: &Expr,
    data_type: RelationalType,
) -> Option<RelationalType> {
    match expression {
        Expr::Nested(inner) => union_item_type(inner, data_type),
        Expr::Value(value) if matches!(value.value, Value::Null) => None,
        _ if is_float_type(&data_type) => {
            Some(literal_scale(expression).map_or(data_type, decimal_type))
        }
        _ => Some(data_type),
    }
}

/// The type that holds a column of two UNION ALL queries; `None` when they do
/// not match. [`promote`] brings a value of either type to it.
pub(super) fn union_type(left: &RelationalType, right: &RelationalType) -> Option<RelationalType> {
    use RelationalType as Type;
    let number = |data_type| is_float_type(data_type) || numeric_scale(data_type).is_some();
    let text = |data_type: &Type| matches!(data_type, Type::Text | Type::Varchar { .. });
    Some(if left == right {
        left.clone()
    } else if number(left) && number(right) {
        match (numeric_scale(left), numeric_scale(right)) {
            (Some(0), Some(0)) if is_integer_type(left) && is_integer_type(right) => Type::BigInt,
            (Some(left), Some(right)) => decimal_type(left.max(right)),
            _ => Type::Float,
        }
    } else if text(left) && text(right) {
        Type::Text
    } else if matches!(
        (left, right),
        (Type::Date, Type::TimestampUtc) | (Type::TimestampUtc, Type::Date)
    ) {
        Type::TimestampUtc
    } else {
        return None;
    })
}

/// `value` in the wider type its context settled on: numbers as PostgreSQL
/// promotes them, or a DATE among timestamps.
pub(super) fn promote(
    value: RelationalValue,
    data_type: Option<&RelationalType>,
) -> Result<RelationalValue> {
    Ok(match (value, data_type) {
        (RelationalValue::Integer(value), Some(data_type)) if is_float_type(data_type) => {
            RelationalValue::Float(value as f64)
        }
        (RelationalValue::Integer(value), Some(RelationalType::Decimal { .. })) => {
            RelationalValue::Decimal(value.to_string())
        }
        (RelationalValue::Decimal(value), Some(data_type)) if is_float_type(data_type) => {
            RelationalValue::Float(decimal_float(&value)?)
        }
        (value @ RelationalValue::Date(_), Some(RelationalType::TimestampUtc)) => {
            cast(value, &RelationalType::TimestampUtc)?
        }
        (value, _) => value,
    })
}

fn decimal_float(value: &str) -> Result<f64> {
    value
        .parse()
        .map_err(|_| invalid(format!("{value} is not a valid NUMERIC")))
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

/// The first known type among `expressions`. Numbers of several kinds settle
/// on float, then NUMERIC, then integer, as PostgreSQL promotes them; a string
/// literal decides the type only when nothing else does.
fn common_type<'a>(
    expressions: impl IntoIterator<Item = &'a Expr>,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<Option<RelationalType>> {
    let mut found = None;
    let mut floating = false;
    let mut literal = false;
    let mut exact = false;
    let mut string = false;
    let mut instant = false;
    let mut scale = 0;
    for expression in expressions {
        if is_string_literal(expression) {
            string = true;
        } else if let Some(data_type) = scalar_type(expression, row, parameters)? {
            instant |= data_type == RelationalType::TimestampUtc;
            if is_float_type(&data_type) {
                match literal_scale(expression) {
                    Some(digits) => {
                        literal = true;
                        scale = scale.max(digits);
                    }
                    None => floating = true,
                }
            } else if let Some(digits) = numeric_scale(&data_type) {
                exact |= matches!(data_type, RelationalType::Decimal { .. });
                scale = scale.max(digits);
            }
            found.get_or_insert(data_type);
        }
    }
    Ok(match found {
        Some(data_type) if numeric_scale(&data_type).is_some() || is_float_type(&data_type) => {
            Some(if floating || (literal && !exact) {
                RelationalType::Float
            } else if exact {
                decimal_type(scale)
            } else {
                data_type
            })
        }
        Some(RelationalType::Date) if instant => Some(RelationalType::TimestampUtc),
        // The literal may be longer than the column it stands beside.
        None | Some(RelationalType::Varchar { .. }) if string => Some(RelationalType::Text),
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
        expression if calendar::is_interval_arithmetic(expression) => {
            Some(RelationalType::TimestampUtc)
        }
        Expr::BinaryOp { left, op, right } if is_arithmetic(op) => {
            match common_type([&**left, &**right], row, parameters)? {
                Some(data_type) if is_integer_type(&data_type) => Some(RelationalType::BigInt),
                Some(RelationalType::Decimal { scale, .. }) => {
                    let digits = |operand: &Expr| -> Result<u8> {
                        Ok(match literal_scale(operand) {
                            Some(digits) => digits,
                            None => scalar_type(operand, row, parameters)?
                                .as_ref()
                                .and_then(numeric_scale)
                                .unwrap_or(scale),
                        })
                    };
                    Some(decimal_type(decimal::result_scale(
                        op,
                        digits(left)?,
                        digits(right)?,
                    )))
                }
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
        Expr::Cast { .. } => Some(cast_parts(expression)?.1),
        Expr::Extract { field, .. } => Some(calendar::part_type(&field.to_string())),
        Expr::Position { .. } => Some(RelationalType::BigInt),
        Expr::Ceil { expr, .. } | Expr::Floor { expr, .. } => {
            rounded_type(scalar_type(expr, row, parameters)?)
        }
        Expr::Function(function) => {
            let name = function_name(function);
            let arguments = function_arguments(function)?;
            match name.as_str() {
                "lower" | "upper" | "btrim" | "ltrim" | "rtrim" | "trim" | "substr"
                | "substring" | "replace" | "concat" | "left" | "right" | "reverse" | "to_char" => {
                    Some(RelationalType::Text)
                }
                "length" | "char_length" | "character_length" | "octet_length" | "strpos" => {
                    Some(RelationalType::BigInt)
                }
                "date_part" => Some(calendar::part_type(date_part_field(&arguments)?)),
                "abs" => common_type(arguments.iter().copied().take(1), row, parameters)?,
                "round" | "ceiling" => {
                    let operand = common_type(arguments.iter().copied().take(1), row, parameters)?;
                    match (operand, arguments.get(1)) {
                        // ROUND(x, 4) has four digits whatever `x` declares.
                        (Some(RelationalType::Decimal { scale, .. }), Some(digits)) => {
                            Some(decimal_type(
                                integer_literal(digits)
                                    .ok()
                                    .and_then(|digits| u8::try_from(digits).ok())
                                    .map_or(decimal::MAX_DIGITS, |digits| digits.max(scale))
                                    .min(decimal::MAX_DIGITS),
                            ))
                        }
                        (operand, _) => rounded_type(operand),
                    }
                }
                "time_bucket" | "date_trunc" => Some(RelationalType::TimestampUtc),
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
                RelationalValue::Decimal(value) => Ok(RelationalValue::Decimal(
                    decimal::Decimal::parse(&value)?.negate().to_string(),
                )),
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
        Expr::BinaryOp { left, op, right }
            if calendar::is_interval(left) || calendar::is_interval(right) =>
        {
            let (at, interval, subtract) = match op {
                BinaryOperator::Plus if calendar::is_interval(right) => (left, right, false),
                BinaryOperator::Plus => (right, left, false),
                BinaryOperator::Minus if calendar::is_interval(right) => (left, right, true),
                _ => return Err(interval_misuse()),
            };
            let interval = calendar::interval(interval)?;
            match calendar::moment(&moment_value(at, row, parameters)?)? {
                Some(at) => calendar::timestamp(calendar::shift(at, interval, subtract)?),
                None => Ok(RelationalValue::Null),
            }
        }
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
                let (left, right) = widen(left, right)?;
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
                let (left, right) = widen(left, right)?;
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
            let (subject, candidates) = widen_list(subject, candidates)?;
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
            let (subject, bounds) = widen_list(subject, vec![low, high])?;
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
        expression if calendar::is_interval(expression) => Err(interval_misuse()),
        Expr::Cast { .. } => cast_value(expression, row, parameters),
        Expr::Extract { field, expr, .. } => {
            match calendar::moment(&moment_value(expr, row, parameters)?)? {
                Some(at) => calendar::part(&field.to_string(), at),
                None => Ok(RelationalValue::Null),
            }
        }
        Expr::Ceil { expr, field } | Expr::Floor { expr, field } => {
            if !matches!(
                field,
                CeilFloorKind::DateTimeField(DateTimeField::NoDateTime)
            ) {
                return Err(unsupported(
                    "CEIL and FLOOR take one argument in relational v1",
                ));
            }
            round(
                value(expr, hint, row, parameters)?,
                None,
                if matches!(expression, Expr::Ceil { .. }) {
                    Rounding::Up
                } else {
                    Rounding::Down
                },
            )
        }
        Expr::Position { expr, r#in } => position(
            text(value(r#in, Some(&RelationalType::Text), row, parameters)?)?,
            text(value(expr, Some(&RelationalType::Text), row, parameters)?)?,
        ),
        Expr::Function(function) => function_value(function, hint, row, parameters),
        _ => Err(unsupported(
            "expression is outside the scalar relational v1 subset",
        )),
    }
}

fn interval_misuse() -> GaussError {
    unsupported("an interval can only be added to or subtracted from a date or timestamp")
}

/// An operand that must be a DATE or TIMESTAMPTZ.
fn moment_value(
    expression: &Expr,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<RelationalValue> {
    value(
        expression,
        Some(&RelationalType::TimestampUtc),
        row,
        parameters,
    )
}

/// The operand and target type of a cast; an unsized VARCHAR is TEXT.
pub(super) fn cast_parts(expression: &Expr) -> Result<(&Expr, RelationalType)> {
    let Expr::Cast {
        kind,
        expr,
        data_type,
        format,
    } = expression
    else {
        return Err(invalid("expected a cast"));
    };
    if !matches!(kind, CastKind::Cast | CastKind::DoubleColon) || format.is_some() {
        return Err(unsupported(
            "only CAST(expr AS type) and expr::type are supported",
        ));
    }
    let target = match data_type {
        DataType::Varchar(None) | DataType::CharacterVarying(None) => RelationalType::Text,
        data_type => relational_type(data_type)?,
    };
    Ok((expr, target))
}

/// The digits of a signed number literal.
fn number_literal(expression: &Expr) -> Option<String> {
    match expression {
        Expr::Nested(inner) => number_literal(inner),
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr,
        } => number_literal(expr)
            .filter(|number| !number.starts_with('-'))
            .map(|number| format!("-{number}")),
        Expr::Value(value) => match &value.value {
            Value::Number(number, _) => Some(number.to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// Evaluates `CAST(expr AS type)`. A literal is read as the target type first,
/// so that every literal form the type accepts keeps working. A number with a
/// fraction is NUMERIC, as in PostgreSQL: it keeps its digits and rounds half
/// away from zero.
pub(super) fn cast_value(
    expression: &Expr,
    row: &dyn ScalarRow,
    parameters: &[RelationalValue],
) -> Result<RelationalValue> {
    let (operand, target) = cast_parts(expression)?;
    if matches!(operand, Expr::Value(_))
        && let Ok(value) = expression_value(operand, &target, parameters, &mut 0)
    {
        return Ok(value);
    }
    if let Some(number) = number_literal(operand)
        && number.parse::<i64>().is_err()
    {
        return cast(RelationalValue::Decimal(number), &target);
    }
    cast(value(operand, None, row, parameters)?, &target)
}

/// PostgreSQL's explicit conversion of `value` to `target`.
pub(super) fn cast(value: RelationalValue, target: &RelationalType) -> Result<RelationalValue> {
    use RelationalType as Type;
    use RelationalValue as Value;
    let not_valid = |text: &str| invalid(format!("{text:?} is not a valid {target:?}"));
    let output = match (target, value) {
        (_, Value::Null) => return Ok(Value::Null),
        (Type::Text | Type::Varchar { .. }, value) => {
            let output = match calendar_text(&value)? {
                Some(output) => output,
                None => text(value)?.unwrap_or_default(),
            };
            Value::Text(match target {
                Type::Varchar { length } => output.chars().take(*length).collect(),
                _ => output,
            })
        }
        (Type::Boolean, Value::Integer(value)) => Value::Boolean(value != 0),
        (Type::Boolean, Value::Text(value)) => {
            Value::Boolean(match value.trim().to_ascii_lowercase().as_str() {
                "true" | "t" | "yes" | "y" | "on" | "1" => true,
                "false" | "f" | "no" | "n" | "off" | "0" => false,
                _ => return Err(not_valid(&value)),
            })
        }
        (target, value) if is_integer_type(target) => Value::Integer(match value {
            Value::Integer(value) => value,
            Value::Boolean(value) => i64::from(value),
            Value::Float(value) => {
                let rounded = value.round_ties_even();
                // 2^63 is exact in f64 and is the first value past BIGINT.
                if !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&rounded) {
                    return Err(invalid("BIGINT value is out of range"));
                }
                rounded as i64
            }
            Value::Decimal(value) => decimal::Decimal::parse(&value)?
                .round(0, Rounding::Nearest)?
                .to_string()
                .parse()
                .map_err(|_| invalid("BIGINT value is out of range"))?,
            Value::Text(value) => value.trim().parse().map_err(|_| not_valid(&value))?,
            _ => return Err(cast_unsupported(target)),
        }),
        (target, value) if is_float_type(target) => Value::Float(match value {
            Value::Float(value) => value,
            Value::Integer(value) => value as f64,
            Value::Decimal(value) | Value::Text(value) => {
                value.trim().parse().map_err(|_| not_valid(&value))?
            }
            _ => return Err(cast_unsupported(target)),
        }),
        (Type::Decimal { scale, .. }, value) => {
            let digits = match value {
                Value::Integer(value) => value.to_string(),
                Value::Float(value) => value.to_string(),
                Value::Decimal(value) => value,
                Value::Text(value) => value.trim().to_string(),
                _ => return Err(cast_unsupported(target)),
            };
            let number = decimal::Decimal::parse(&digits).map_err(|_| not_valid(&digits))?;
            // Fewer digits than the type allows stay as they are.
            let scale = number.scale().min(*scale);
            Value::Decimal(number.round(scale, Rounding::Nearest)?.to_string())
        }
        (Type::Date | Type::TimestampUtc, value) => {
            let at = match &value {
                Value::Text(value) => calendar::parse_moment(value)?,
                Value::Date(_) | Value::TimestampUtc(_) => calendar::moment(&value)?
                    .ok_or_else(|| invalid("a DATE or TIMESTAMPTZ value is required"))?,
                _ => return Err(cast_unsupported(target)),
            };
            if *target == Type::Date {
                calendar::date(at)?
            } else {
                calendar::timestamp(at)?
            }
        }
        (target, Value::Text(value)) => string_value(&value, target)?,
        (target, value) => {
            validate_value(target, &value).map_err(|_| cast_unsupported(target))?;
            value
        }
    };
    validate_value(target, &output)?;
    Ok(output)
}

fn cast_unsupported(target: &RelationalType) -> GaussError {
    unsupported(format!("this cast to {target:?} is outside relational v1"))
}

/// A timestamp prints as PostgreSQL prints it, not as it is stored.
fn calendar_text(value: &RelationalValue) -> Result<Option<String>> {
    match value {
        RelationalValue::TimestampUtc(_) => {
            Ok(calendar::moment(value)?.map(calendar::timestamp_as_text))
        }
        _ => Ok(None),
    }
}

/// Rounding can carry into one more digit: `ROUND(9.99::NUMERIC(3,2))` is 10.
fn rounded_type(data_type: Option<RelationalType>) -> Option<RelationalType> {
    match data_type {
        Some(RelationalType::Decimal { precision, scale }) => Some(RelationalType::Decimal {
            precision: precision.saturating_add(1).min(38),
            scale,
        }),
        other => other,
    }
}

/// `ROUND`, `CEIL` and `FLOOR`. A float rounds half to even without a scale,
/// as PostgreSQL does, and half away from zero with one.
fn round(
    value: RelationalValue,
    scale: Option<usize>,
    rounding: Rounding,
) -> Result<RelationalValue> {
    Ok(match value {
        RelationalValue::Null | RelationalValue::Integer(_) => value,
        RelationalValue::Decimal(value) => {
            let scale = u8::try_from(scale.unwrap_or(0))
                .map_err(|_| invalid("ROUND scale is out of range"))?;
            RelationalValue::Decimal(
                decimal::Decimal::parse(&value)?
                    .round(scale, rounding)?
                    .to_string(),
            )
        }
        RelationalValue::Float(value) => RelationalValue::Float(match (scale, rounding) {
            (Some(scale), _) => {
                let factor = 10_f64.powi(i32::try_from(scale).unwrap_or(i32::MAX));
                let scaled = value * factor;
                // Too many digits asked for: nothing is left to round.
                if scaled.is_finite() {
                    scaled.round() / factor
                } else {
                    value
                }
            }
            (None, Rounding::Nearest) => value.round_ties_even(),
            (None, Rounding::Up) => value.ceil(),
            (None, Rounding::Down) => value.floor(),
        }),
        _ => return Err(invalid("rounding requires a number")),
    })
}

/// The 1-based character position of `needle`, or 0 when it is absent.
fn position(subject: Option<String>, needle: Option<String>) -> Result<RelationalValue> {
    let (Some(subject), Some(needle)) = (subject, needle) else {
        return Ok(RelationalValue::Null);
    };
    Ok(RelationalValue::Integer(
        subject
            .find(&needle)
            .map_or(0, |byte| subject[..byte].chars().count() as i64 + 1),
    ))
}

/// `DATE_PART`'s field, which decides the result type before any row is read.
fn date_part_field<'a>(arguments: &[&'a Expr]) -> Result<&'a str> {
    if let [Expr::Value(field), _] = arguments
        && let Value::SingleQuotedString(field) = &field.value
    {
        return Ok(field);
    }
    Err(unsupported(
        "date_part requires a literal field name and a date or timestamp",
    ))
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
    // `None` for a string literal: the other side types it.
    let operand_type = |operand: &Expr| {
        if is_string_literal(operand) {
            Ok(None)
        } else {
            scalar_type(operand, row, parameters)
        }
    };
    let left_type = operand_type(left)?;
    let right_type = operand_type(right)?;
    // A number beside a NUMERIC operand is read as NUMERIC, not as a float.
    let exact = match (&left_type, &right_type) {
        (Some(RelationalType::Decimal { .. }), _) | (_, Some(RelationalType::Decimal { .. })) => {
            common_type([left, right], row, parameters)?
                .filter(|data_type| matches!(data_type, RelationalType::Decimal { .. }))
        }
        _ => None,
    };
    let hint = |expression: &Expr, own: &Option<RelationalType>, other: &Option<RelationalType>| {
        exact
            .clone()
            .filter(|_| literal_scale(expression).is_some())
            .or_else(|| own.clone())
            .or_else(|| other.clone())
    };
    let left_hint = hint(left, &left_type, &right_type);
    let right_hint = hint(right, &right_type, &left_type);
    Ok((
        value(left, left_hint.as_ref(), row, parameters)?,
        value(right, right_hint.as_ref(), row, parameters)?,
    ))
}

/// Mixed numbers meet as float, else as NUMERIC, like PostgreSQL's promotion.
fn widen(
    left: RelationalValue,
    right: RelationalValue,
) -> Result<(RelationalValue, RelationalValue)> {
    let target = numeric_target([&left, &right]);
    Ok((
        promote(left, target.as_ref())?,
        promote(right, target.as_ref())?,
    ))
}

fn numeric_target<'a>(
    values: impl IntoIterator<Item = &'a RelationalValue>,
) -> Option<RelationalType> {
    let mut target = None;
    for value in values {
        match value {
            RelationalValue::Float(_) => return Some(RelationalType::Float),
            RelationalValue::Decimal(_) => target = Some(decimal_type(decimal::MAX_DIGITS)),
            _ => {}
        }
    }
    target
}

fn widen_list(
    subject: RelationalValue,
    candidates: Vec<RelationalValue>,
) -> Result<(RelationalValue, Vec<RelationalValue>)> {
    let target = numeric_target(std::iter::once(&subject).chain(&candidates));
    Ok((
        promote(subject, target.as_ref())?,
        candidates
            .into_iter()
            .map(|value| promote(value, target.as_ref()))
            .collect::<Result<_>>()?,
    ))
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
                let (subject, candidate) = widen(subject.clone(), candidate)?;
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
    promote(value(expression, data_type, row, parameters)?, data_type)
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
                RelationalValue::Decimal(value) => Ok(RelationalValue::Decimal(
                    value.trim_start_matches(['-', '+']).to_string(),
                )),
                _ => Err(invalid("abs requires a number")),
            }
        }
        "time_bucket" => {
            require_arity(&name, &arguments, 2, 2)?;
            let width = if calendar::is_interval(arguments[0]) {
                Some(calendar::interval(arguments[0])?)
            } else {
                text_argument(0)?
                    .as_deref()
                    .map(calendar::parse_interval)
                    .transpose()?
            };
            let at = calendar::moment(&moment_value(arguments[1], row, parameters)?)?;
            match (width, at) {
                (Some(width), Some(at)) => calendar::timestamp(calendar::time_bucket(width, at)?),
                _ => Ok(RelationalValue::Null),
            }
        }
        "date_trunc" | "to_char" => {
            require_arity(&name, &arguments, 2, 2)?;
            let (at, format) = if name == "to_char" { (0, 1) } else { (1, 0) };
            let format = text_argument(format)?;
            let at = calendar::moment(&moment_value(arguments[at], row, parameters)?)?;
            match (format, at) {
                (Some(format), Some(at)) if name == "to_char" => {
                    calendar::to_char(at, &format).map(RelationalValue::Text)
                }
                (Some(unit), Some(at)) => calendar::timestamp(calendar::date_trunc(&unit, at)?),
                _ => Ok(RelationalValue::Null),
            }
        }
        "date_part" => {
            let field = date_part_field(&arguments)?;
            match calendar::moment(&moment_value(arguments[1], row, parameters)?)? {
                Some(at) => calendar::part(field, at),
                None => Ok(RelationalValue::Null),
            }
        }
        "strpos" => {
            require_arity(&name, &arguments, 2, 2)?;
            position(text_argument(0)?, text_argument(1)?)
        }
        "reverse" => {
            require_arity(&name, &arguments, 1, 1)?;
            Ok(text_argument(0)?.map_or(RelationalValue::Null, |text| {
                RelationalValue::Text(text.chars().rev().collect())
            }))
        }
        "ceiling" => {
            require_arity(&name, &arguments, 1, 1)?;
            round(
                value(arguments[0], hint, row, parameters)?,
                None,
                Rounding::Up,
            )
        }
        "round" => {
            require_arity(&name, &arguments, 1, 2)?;
            let subject = value(arguments[0], hint, row, parameters)?;
            let scale = match arguments.get(1) {
                None => None,
                Some(_) => match integer(integer_argument(1)?, "round scale")? {
                    None => return Ok(RelationalValue::Null),
                    Some(scale) => Some(usize::try_from(scale).map_err(|_| {
                        unsupported("round with a negative scale is outside relational v1")
                    })?),
                },
            };
            round(subject, scale, Rounding::Nearest)
        }
        "coalesce" | "greatest" | "least" | "nullif" => {
            if name == "nullif" {
                require_arity(&name, &arguments, 2, 2)?;
            } else if arguments.is_empty() {
                return Err(invalid(format!("{name} requires at least one argument")));
            }
            let data_type =
                common_type(arguments.iter().copied(), row, parameters)?.or_else(|| hint.cloned());
            let evaluate = |index: usize| -> Result<RelationalValue> {
                result(arguments[index], data_type.as_ref(), row, parameters)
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

/// The direct operands of an expression the scalar evaluator understands.
pub(super) fn children(expression: &Expr) -> Vec<&Expr> {
    match expression {
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::Cast { expr: inner, .. }
        | Expr::Extract { expr: inner, .. }
        | Expr::Ceil { expr: inner, .. }
        | Expr::Floor { expr: inner, .. } => vec![inner],
        Expr::Position { expr, r#in } => vec![expr, r#in],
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
