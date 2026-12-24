//! Window functions: `ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...)`.
//!
//! A query with window functions runs in two steps. The inner query is the
//! same query without them: it applies FROM, WHERE, GROUP BY and HAVING, and
//! projects every expression the windows and the select list need. The window
//! columns are then computed over its rows, and the select list, DISTINCT,
//! ORDER BY and LIMIT are applied on top.
// shortcut: the inner rows are held in memory, within the budget of
// `charge_query_state`. Without a GROUP BY the inner query also keeps
// MAX_ROWS_PER_RESULT; spill the rows if windows over raw rows need more.
use super::*;
use sqlparser::ast::{
    Function, Ident, NamedWindowDefinition, NamedWindowExpr, OrderByExpr, Select, Visit, Visitor,
    WindowFrameBound, WindowFrameUnits, WindowSpec, WindowType,
};
use std::ops::ControlFlow;

/// Looks for an expression outside nested queries, which have their own scope.
struct Finder {
    queries: usize,
    wanted: fn(&Expr) -> bool,
}

impl Visitor for Finder {
    type Break = ();

    fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<()> {
        self.queries += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _: &Query) -> ControlFlow<()> {
        self.queries -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        if self.queries == 0 && (self.wanted)(expression) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

fn finds(node: &impl Visit, wanted: fn(&Expr) -> bool) -> bool {
    node.visit(&mut Finder { queries: 0, wanted }).is_break()
}

fn is_call(expression: &Expr) -> bool {
    matches!(expression, Expr::Function(function) if function.over.is_some())
}

fn contains(node: &impl Visit) -> bool {
    finds(node, is_call)
}

/// True when `expression` is the same for every row. Constants stay in place,
/// where the scalar evaluator types them from the other operand.
fn is_constant(expression: &Expr) -> bool {
    !finds(expression, |expression| {
        matches!(
            expression,
            Expr::Identifier(_)
                | Expr::CompoundIdentifier(_)
                | Expr::Function(_)
                | Expr::Subquery(_)
                | Expr::Exists { .. }
                | Expr::In {
                    target: InTarget::Subquery(_),
                    ..
                }
        )
    })
}

/// True when the select list or ORDER BY needs [`execute`]. Windows in other
/// clauses count too, so that they get their own error.
pub(super) fn is_windowed(query: &Query, select: &Select) -> bool {
    contains(select) || query.order_by.as_ref().is_some_and(contains)
}

fn specification_expressions(specification: &WindowSpec) -> Vec<&Expr> {
    let mut output = specification.partition_by.iter().collect::<Vec<_>>();
    output.extend(specification.order_by.iter().map(|item| &item.expr));
    if let Some(frame) = &specification.window_frame {
        for bound in std::iter::once(&frame.start_bound).chain(&frame.end_bound) {
            if let WindowFrameBound::Preceding(Some(offset))
            | WindowFrameBound::Following(Some(offset)) = bound
            {
                output.push(offset);
            }
        }
    }
    output
}

/// The expressions of a function call outside its argument list. Everything
/// that authorizes a query must walk these as well as the arguments.
pub(super) fn clauses(function: &Function) -> Vec<&Expr> {
    let mut output = match &function.over {
        Some(WindowType::WindowSpec(specification)) => specification_expressions(specification),
        // The definition is walked with the WINDOW clause.
        Some(WindowType::NamedWindow(_)) | None => Vec::new(),
    };
    output.extend(function.filter.as_deref());
    output.extend(function.within_group.iter().map(|item| &item.expr));
    output
}

/// The expressions of a query's `WINDOW name AS (...)` definitions.
pub(super) fn named_window_expressions(select: &Select) -> Vec<&Expr> {
    select
        .named_window
        .iter()
        .flat_map(|NamedWindowDefinition(_, definition)| match definition {
            NamedWindowExpr::WindowSpec(specification) => specification_expressions(specification),
            NamedWindowExpr::NamedWindow(_) => Vec::new(),
        })
        .collect()
}

/// One window function call as written.
struct Call<'e> {
    function: &'e Function,
    name: String,
    arguments: Vec<&'e Expr>,
    specification: &'e WindowSpec,
}

impl<'e> Call<'e> {
    fn parse(expression: &'e Expr, select: &'e Select) -> Result<Self> {
        let Expr::Function(function) = expression else {
            return Err(invalid("expected a window function"));
        };
        let name = function.name.to_string().to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "row_number"
                | "rank"
                | "dense_rank"
                | "percent_rank"
                | "cume_dist"
                | "ntile"
                | "lag"
                | "lead"
                | "first_value"
                | "last_value"
                | "count"
                | "sum"
                | "avg"
                | "min"
                | "max"
                | "stddev"
                | "stddev_samp"
                | "stddev_pop"
                | "variance"
                | "var_samp"
                | "var_pop"
        ) {
            return Err(unsupported(format!(
                "window function {name} is outside relational v1"
            )));
        }
        let FunctionArguments::List(list) = &function.args else {
            return Err(invalid(format!("{name} requires an argument list")));
        };
        if function.uses_odbc_syntax
            || !matches!(function.parameters, FunctionArguments::None)
            || function.filter.is_some()
            || function.null_treatment.is_some()
            || !function.within_group.is_empty()
            || !list.clauses.is_empty()
            || matches!(list.duplicate_treatment, Some(DuplicateTreatment::Distinct))
        {
            return Err(unsupported(format!(
                "{name}: DISTINCT, FILTER, null treatment and ordered arguments are outside \
                 relational v1 for window functions"
            )));
        }
        let mut arguments = Vec::new();
        for argument in &list.args {
            match argument {
                FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) => arguments.push(argument),
                FunctionArg::Unnamed(FunctionArgExpr::Wildcard) if name == "count" => {}
                _ => {
                    return Err(invalid(format!(
                        "{name} arguments must be positional expressions"
                    )));
                }
            }
        }
        let call = Self {
            function,
            name,
            arguments,
            specification: Self::specification(function, select)?,
        };
        if call
            .arguments
            .iter()
            .copied()
            .chain(specification_expressions(call.specification))
            .any(contains)
        {
            return Err(invalid("window function calls cannot be nested"));
        }
        Ok(call)
    }

    fn specification(function: &'e Function, select: &'e Select) -> Result<&'e WindowSpec> {
        let extends_another =
            || unsupported("a window that extends a named window is outside relational v1");
        let name = match &function.over {
            Some(WindowType::WindowSpec(specification)) => {
                return if specification.window_name.is_none() {
                    Ok(specification)
                } else {
                    Err(extends_another())
                };
            }
            Some(WindowType::NamedWindow(name)) => normalize_ident(&name.value),
            None => return Err(invalid("window function requires an OVER clause")),
        };
        let definition = select
            .named_window
            .iter()
            .find(|NamedWindowDefinition(defined, _)| normalize_ident(&defined.value) == name)
            .ok_or_else(|| invalid(format!("window {name} does not exist")))?;
        match &definition.1 {
            NamedWindowExpr::WindowSpec(specification) if specification.window_name.is_none() => {
                Ok(specification)
            }
            _ => Err(extends_another()),
        }
    }

    /// The expressions the inner query must evaluate for this call. The first
    /// argument is always one of them, so that aggregates read a column.
    fn inputs(&self) -> impl Iterator<Item = &'e Expr> {
        let first = self.arguments.first().copied();
        let others = self
            .arguments
            .iter()
            .skip(1)
            .copied()
            .chain(self.specification.partition_by.iter())
            .chain(self.specification.order_by.iter().map(|item| &item.expr))
            .filter(|expression| !is_constant(expression))
            .collect::<Vec<_>>();
        first.into_iter().chain(others)
    }
}

/// The parts of `expression` the inner query must evaluate, and its window
/// calls: a part is as large as it can be without containing a window.
fn collect<'e>(expression: &'e Expr, slots: &mut Vec<Slot>, calls: &mut Vec<&'e Expr>) {
    if !contains(expression) {
        if !is_constant(expression) {
            add_slot(slots, expression, None);
        }
    } else if is_call(expression) {
        if !calls.contains(&expression) {
            calls.push(expression);
        }
    } else {
        for child in scalar::children(expression) {
            collect(child, slots, calls);
        }
    }
}

/// One item of the inner select list, with the alias HAVING may name.
type Slot = (Expr, Option<Ident>);

fn add_slot(slots: &mut Vec<Slot>, expression: &Expr, alias: Option<&Ident>) {
    if !slots.iter().any(|(known, _)| known == expression) {
        slots.push((expression.clone(), alias.cloned()));
    }
}

/// A computed column: an inner select item or a finished window call.
type Leaf = (Expr, RelationalType);

fn position(leaves: &[Leaf], expression: &Expr) -> Option<usize> {
    leaves.iter().position(|(leaf, _)| leaf == expression)
}

/// Resolves the computed columns inside a larger select-list expression.
struct LeafRow<'a> {
    leaves: &'a [Leaf],
    /// `None` while planning.
    row: Option<&'a [RelationalValue]>,
}

impl scalar::ScalarRow for LeafRow<'_> {
    fn leaf_type(&self, expression: &Expr) -> Result<Option<RelationalType>> {
        Ok(position(self.leaves, expression).map(|index| self.leaves[index].1.clone()))
    }

    fn leaf_value(&self, expression: &Expr) -> Result<Option<RelationalValue>> {
        let Some(index) = position(self.leaves, expression) else {
            return Ok(None);
        };
        let row = self
            .row
            .ok_or_else(|| invalid("window expression needs a row"))?;
        Ok(Some(row[index].clone()))
    }
}

fn constant(
    expression: &Expr,
    data_type: &RelationalType,
    parameters: &[RelationalValue],
) -> Result<RelationalValue> {
    let no_columns = scalar::QueryScalarRow {
        columns: &[],
        row: None,
    };
    scalar::value(expression, Some(data_type), &no_columns, parameters)
}

fn order_specification(item: &OrderByExpr, index: usize) -> Result<QueryOrderSpec> {
    if item.with_fill.is_some() {
        return Err(unsupported("ORDER BY WITH FILL is outside relational v1"));
    }
    Ok(QueryOrderSpec {
        index: Some(index),
        ascending: order_ascending(&item.options)?,
        nulls_first: item.options.nulls_first,
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Bound {
    UnboundedPreceding,
    Preceding(usize),
    Current,
    Following(usize),
    UnboundedFollowing,
}

impl Bound {
    fn parse(bound: &WindowFrameBound, rows: bool, parameters: &[RelationalValue]) -> Result<Self> {
        let offset = |distance: &Expr| -> Result<usize> {
            if !rows {
                return Err(unsupported(
                    "RANGE frames take only UNBOUNDED and CURRENT ROW bounds in relational v1",
                ));
            }
            let value = if is_constant(distance) {
                constant(distance, &RelationalType::BigInt, parameters)?
            } else {
                RelationalValue::Null
            };
            match value {
                RelationalValue::Integer(value) => usize::try_from(value).ok(),
                _ => None,
            }
            .ok_or_else(|| invalid("window frame offset must be a non-negative integer constant"))
        };
        Ok(match bound {
            WindowFrameBound::CurrentRow => Self::Current,
            WindowFrameBound::Preceding(None) => Self::UnboundedPreceding,
            WindowFrameBound::Following(None) => Self::UnboundedFollowing,
            WindowFrameBound::Preceding(Some(distance)) => Self::Preceding(offset(distance)?),
            WindowFrameBound::Following(Some(distance)) => Self::Following(offset(distance)?),
        })
    }

    fn rank(self) -> u8 {
        match self {
            Self::UnboundedPreceding => 0,
            Self::Preceding(_) => 1,
            Self::Current => 2,
            Self::Following(_) => 3,
            Self::UnboundedFollowing => 4,
        }
    }
}

struct Frame {
    /// ROWS counts rows; RANGE widens CURRENT ROW to its ORDER BY peers.
    rows: bool,
    start: Bound,
    end: Bound,
}

impl Frame {
    fn parse(specification: &WindowSpec, parameters: &[RelationalValue]) -> Result<Self> {
        let Some(frame) = &specification.window_frame else {
            return Ok(Self {
                rows: false,
                start: Bound::UnboundedPreceding,
                end: Bound::Current,
            });
        };
        let rows = match frame.units {
            WindowFrameUnits::Rows => true,
            WindowFrameUnits::Range => false,
            WindowFrameUnits::Groups => {
                return Err(unsupported(
                    "GROUPS window frames are outside relational v1",
                ));
            }
        };
        let start = Bound::parse(&frame.start_bound, rows, parameters)?;
        let end = match &frame.end_bound {
            Some(bound) => Bound::parse(bound, rows, parameters)?,
            None => Bound::Current,
        };
        if start == Bound::UnboundedFollowing
            || end == Bound::UnboundedPreceding
            || start.rank() > end.rank()
        {
            return Err(invalid("window frame cannot end before it starts"));
        }
        Ok(Self { rows, start, end })
    }

    /// The frame of the row at `index` as a half-open range of its partition.
    /// Both ends only move forward as `index` grows. Empty when start >= end.
    fn range(&self, index: usize, count: usize, peers: (usize, usize)) -> (usize, usize) {
        let start = match self.start {
            Bound::UnboundedPreceding => 0,
            Bound::Preceding(offset) => index.saturating_sub(offset),
            Bound::Current if self.rows => index,
            Bound::Current => peers.0,
            Bound::Following(offset) => index.saturating_add(offset),
            Bound::UnboundedFollowing => count,
        };
        let end = match self.end {
            Bound::UnboundedPreceding => 0,
            Bound::Preceding(offset) => (index + 1).saturating_sub(offset),
            Bound::Current if self.rows => index + 1,
            Bound::Current => peers.1,
            Bound::Following(offset) => index.saturating_add(offset).saturating_add(1),
            Bound::UnboundedFollowing => count,
        };
        (start.min(count), end.min(count))
    }
}

enum Operand {
    Column(usize),
    Constant(RelationalValue),
}

enum Kind {
    RowNumber,
    Rank,
    DenseRank,
    PercentRank,
    CumeDist,
    /// The number of buckets.
    Ntile(usize),
    /// LAG and LEAD: the row `offset` places later; a NULL offset gives NULL.
    Shift {
        value: usize,
        offset: Option<i64>,
        default: Operand,
    },
    FirstValue(usize),
    LastValue(usize),
    Aggregate(AggregateProjection),
}

/// One window call planned over the computed columns.
struct Window {
    kind: Kind,
    partition: Vec<usize>,
    order: Vec<QueryOrderSpec>,
    frame: Frame,
    data_type: RelationalType,
}

impl Window {
    fn plan(call: &Call, leaves: &[Leaf], parameters: &[RelationalValue]) -> Result<Self> {
        let column = |expression: &Expr| {
            position(leaves, expression)
                .ok_or_else(|| invalid(format!("window input {expression} was not evaluated")))
        };
        let name = call.name.as_str();
        let require_arity = |low: usize, high: usize| {
            if (low..=high).contains(&call.arguments.len()) {
                Ok(())
            } else {
                Err(invalid(format!("wrong number of arguments for {name}")))
            }
        };
        let (kind, data_type) = match name {
            "row_number" | "rank" | "dense_rank" => {
                require_arity(0, 0)?;
                let kind = match name {
                    "row_number" => Kind::RowNumber,
                    "rank" => Kind::Rank,
                    _ => Kind::DenseRank,
                };
                (kind, RelationalType::BigInt)
            }
            "percent_rank" | "cume_dist" => {
                require_arity(0, 0)?;
                let kind = if name == "cume_dist" {
                    Kind::CumeDist
                } else {
                    Kind::PercentRank
                };
                (kind, RelationalType::Float)
            }
            "ntile" => {
                require_arity(1, 1)?;
                let buckets = if is_constant(call.arguments[0]) {
                    constant(call.arguments[0], &RelationalType::BigInt, parameters)?
                } else {
                    RelationalValue::Null
                };
                let buckets = match buckets {
                    RelationalValue::Integer(buckets) => usize::try_from(buckets).ok(),
                    _ => None,
                }
                .filter(|buckets| *buckets > 0)
                .ok_or_else(|| invalid("ntile requires a positive integer constant"))?;
                (Kind::Ntile(buckets), RelationalType::Integer)
            }
            "lag" | "lead" => {
                require_arity(1, 3)?;
                let value = column(call.arguments[0])?;
                let data_type = leaves[value].1.clone();
                let offset = match call.arguments.get(1) {
                    None => Some(1),
                    Some(offset) if is_constant(offset) => {
                        match constant(offset, &RelationalType::BigInt, parameters)? {
                            RelationalValue::Integer(offset) => Some(offset),
                            RelationalValue::Null => None,
                            _ => return Err(invalid(format!("{name} offset must be an integer"))),
                        }
                    }
                    Some(_) => {
                        return Err(unsupported(format!(
                            "{name} with an offset that is not constant is outside relational v1"
                        )));
                    }
                };
                let default = match call.arguments.get(2) {
                    None => Operand::Constant(RelationalValue::Null),
                    Some(default) if is_constant(default) => Operand::Constant(scalar::assign(
                        constant(default, &data_type, parameters)?,
                        &data_type,
                    )?),
                    Some(default) => Operand::Column(column(default)?),
                };
                let kind = Kind::Shift {
                    value,
                    offset: if name == "lag" {
                        offset.map(i64::saturating_neg)
                    } else {
                        offset
                    },
                    default,
                };
                (kind, data_type)
            }
            "first_value" | "last_value" => {
                require_arity(1, 1)?;
                let value = column(call.arguments[0])?;
                let kind = if name == "first_value" {
                    Kind::FirstValue(value)
                } else {
                    Kind::LastValue(value)
                };
                (kind, leaves[value].1.clone())
            }
            _ => {
                let projection = aggregate(call, leaves)?;
                let data_type = projection.data_type.clone();
                (Kind::Aggregate(projection), data_type)
            }
        };
        // A constant neither splits a partition nor orders it.
        Ok(Self {
            kind,
            partition: call
                .specification
                .partition_by
                .iter()
                .filter(|expression| !is_constant(expression))
                .map(column)
                .collect::<Result<_>>()?,
            order: call
                .specification
                .order_by
                .iter()
                .filter(|item| !is_constant(&item.expr))
                .map(|item| order_specification(item, column(&item.expr)?))
                .collect::<Result<_>>()?,
            frame: Frame::parse(call.specification, parameters)?,
            data_type,
        })
    }

    /// One value per row of `rows`, in the order of `rows`. `charged` is what
    /// the query holds already; the working memory here ends with the call.
    fn evaluate(
        &self,
        rows: &[Vec<RelationalValue>],
        mut charged: usize,
    ) -> Result<Vec<RelationalValue>> {
        // The place of each row in its partition, and its peers.
        charge_query_state(
            &mut charged,
            rows.len().saturating_mul(3 * std::mem::size_of::<usize>()),
        )?;
        let mut partitions = BTreeMap::<String, Vec<usize>>::new();
        for (index, row) in rows.iter().enumerate() {
            check_sql_cancelled()?;
            let key = self
                .partition
                .iter()
                .map(|&column| row[column].clone())
                .collect::<Vec<_>>();
            match partitions.entry(distinct_row_key(&key)) {
                std::collections::btree_map::Entry::Occupied(entry) => {
                    entry.into_mut().push(index);
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    charge_query_state(&mut charged, entry.key().len().saturating_add(64))?;
                    entry.insert(vec![index]);
                }
            }
        }
        let mut output = vec![RelationalValue::Null; rows.len()];
        for mut members in partitions.into_values() {
            check_sql_cancelled()?;
            members.sort_by(|&left, &right| {
                compare_query_order(&rows[left], left, &rows[right], right, &self.order)
            });
            self.fill(rows, &members, &mut output, charged)?;
        }
        Ok(output)
    }

    /// The half-open range of ORDER BY peers around each partition row.
    fn peers(
        &self,
        rows: &[Vec<RelationalValue>],
        members: &[usize],
    ) -> Result<Vec<(usize, usize)>> {
        let mut peers = vec![(0, 0); members.len()];
        let mut start = 0;
        for end in 1..=members.len() {
            check_sql_cancelled()?;
            if end == members.len()
                || compare_query_order(
                    &rows[members[end - 1]],
                    0,
                    &rows[members[end]],
                    0,
                    &self.order,
                ) != Ordering::Equal
            {
                peers[start..end].fill((start, end));
                start = end;
            }
        }
        Ok(peers)
    }

    /// Values of one partition; `output` starts as NULL everywhere.
    fn fill(
        &self,
        rows: &[Vec<RelationalValue>],
        members: &[usize],
        output: &mut [RelationalValue],
        charged: usize,
    ) -> Result<()> {
        let peers = self.peers(rows, members)?;
        if let Kind::Aggregate(projection) = &self.kind {
            return self.fill_aggregate(projection, rows, members, &peers, output, charged);
        }
        let mut dense_rank = 0;
        for (index, &member) in members.iter().enumerate() {
            check_sql_cancelled()?;
            let range = || self.frame.range(index, members.len(), peers[index]);
            output[member] = match &self.kind {
                Kind::RowNumber => RelationalValue::Integer(index as i64 + 1),
                Kind::Rank => RelationalValue::Integer(peers[index].0 as i64 + 1),
                Kind::DenseRank => {
                    if peers[index].0 == index {
                        dense_rank += 1;
                    }
                    RelationalValue::Integer(dense_rank)
                }
                Kind::PercentRank => RelationalValue::Float(if members.len() == 1 {
                    0.0
                } else {
                    peers[index].0 as f64 / (members.len() - 1) as f64
                }),
                Kind::CumeDist => {
                    RelationalValue::Float(peers[index].1 as f64 / members.len() as f64)
                }
                Kind::Ntile(buckets) => {
                    // The first `larger` buckets hold one row more.
                    let (size, larger) = (members.len() / buckets, members.len() % buckets);
                    let boundary = larger * (size + 1);
                    let bucket = if index < boundary {
                        index / (size + 1)
                    } else {
                        larger + (index - boundary) / size
                    };
                    RelationalValue::Integer(bucket as i64 + 1)
                }
                Kind::Shift { offset: None, .. } => RelationalValue::Null,
                Kind::Shift {
                    value,
                    offset: Some(offset),
                    default,
                } => {
                    let target = (index as i64)
                        .checked_add(*offset)
                        .and_then(|target| usize::try_from(target).ok())
                        .and_then(|target| members.get(target));
                    match (target, default) {
                        (Some(&target), _) => rows[target][*value].clone(),
                        (None, Operand::Constant(default)) => default.clone(),
                        (None, Operand::Column(default)) => {
                            scalar::assign(rows[member][*default].clone(), &self.data_type)?
                        }
                    }
                }
                Kind::FirstValue(value) => match range() {
                    (start, end) if start < end => rows[members[start]][*value].clone(),
                    _ => RelationalValue::Null,
                },
                Kind::LastValue(value) => match range() {
                    (start, end) if start < end => rows[members[end - 1]][*value].clone(),
                    _ => RelationalValue::Null,
                },
                Kind::Aggregate(_) => unreachable!("handled above"),
            };
        }
        Ok(())
    }

    /// Aggregates over moving frames in time linear in the partition.
    ///
    /// The frame is split at `middle`: `suffixes` holds the fold of every
    /// `[i, middle)` and `tail` the fold of `[middle, end)`, so a frame is one
    /// merge. When its start passes `middle`, the frame is folded again and
    /// becomes the new suffixes; each row takes part in that at most once.
    /// Rows are only ever added, never subtracted, so floating-point totals
    /// cannot drift, and a frame that starts at the first row adds in row
    /// order exactly as a plain SUM does.
    fn fill_aggregate(
        &self,
        projection: &AggregateProjection,
        rows: &[Vec<RelationalValue>],
        members: &[usize],
        peers: &[(usize, usize)],
        output: &mut [RelationalValue],
        charged: usize,
    ) -> Result<()> {
        let count = members.len();
        let source = &projection.source;
        let whole =
            (0..count).all(|index| self.frame.range(index, count, peers[index]) == (0, count));
        if whole {
            let group = members
                .iter()
                .map(|&member| &rows[member])
                .collect::<Vec<_>>();
            let value = aggregate_value(projection, &group)?;
            for &member in members {
                output[member] = value.clone();
            }
            return Ok(());
        }
        let mut suffixes = Vec::<Fold>::new();
        let mut suffixes_start = 0;
        let mut middle = 0;
        let mut tail = Fold::default();
        let mut tail_end = 0;
        for (index, &member) in members.iter().enumerate() {
            check_sql_cancelled()?;
            let (start, end) = self.frame.range(index, count, peers[index]);
            if start >= end {
                output[member] = Fold::default().finish(source, rows)?;
                continue;
            }
            if start > 0 && start >= middle {
                charge_query_state(
                    &mut charged.clone(),
                    (end - start).saturating_mul(std::mem::size_of::<Fold>()),
                )?;
                suffixes.clear();
                let mut fold = Fold::default();
                for &row in members[start..end].iter().rev() {
                    check_sql_cancelled()?;
                    fold = Fold::of(source, rows, row)?.merge(fold, source, rows)?;
                    suffixes.push(fold);
                }
                suffixes.reverse();
                suffixes_start = start;
                middle = end;
                tail = Fold::default();
                tail_end = end;
            }
            while tail_end < end {
                check_sql_cancelled()?;
                tail = tail.merge(Fold::of(source, rows, members[tail_end])?, source, rows)?;
                tail_end += 1;
            }
            let fold = if start < middle {
                suffixes[start - suffixes_start].merge(tail, source, rows)?
            } else {
                tail
            };
            output[member] = fold.finish(source, rows)?;
        }
        Ok(())
    }
}

/// The plain aggregate behind `SUM(x) OVER (...)`, reading the computed column
/// of `x`; its type rules are those of the aggregate.
fn aggregate(call: &Call, leaves: &[Leaf]) -> Result<AggregateProjection> {
    let column_name = |index: usize| format!("\0window{index}");
    let columns = leaves
        .iter()
        .enumerate()
        .map(|(index, (_, data_type))| QueryColumn {
            qualifier: String::new(),
            name: column_name(index),
            data_type: data_type.clone(),
        })
        .collect::<Vec<_>>();
    let mut function = call.function.clone();
    function.over = None;
    if let [argument] = call.arguments.as_slice()
        && let FunctionArguments::List(list) = &mut function.args
    {
        let index = position(leaves, argument)
            .ok_or_else(|| invalid(format!("window input {argument} was not evaluated")))?;
        list.args = vec![FunctionArg::Unnamed(FunctionArgExpr::Expr(
            Expr::Identifier(Ident::new(column_name(index))),
        ))];
    }
    parse_aggregate_projection(&columns, &Expr::Function(function), None)
}

/// An aggregate over part of a frame.
#[derive(Clone, Copy, Default)]
struct Fold {
    /// Rows counted: all of them for `COUNT(*)`, otherwise the non-NULL ones.
    count: u64,
    total: decimal::Total,
    /// The row that holds the MIN or MAX.
    extreme: Option<usize>,
    spread: spread::Spread,
}

impl Fold {
    fn column(source: &AggregateSource) -> Result<usize> {
        match source {
            AggregateSource::Count(index)
            | AggregateSource::Sum(index)
            | AggregateSource::Avg(index)
            | AggregateSource::Min(index)
            | AggregateSource::Max(index)
            | AggregateSource::Spread(index, _) => Ok(*index),
            _ => Err(invalid("window aggregate requires a column")),
        }
    }

    fn of(source: &AggregateSource, rows: &[Vec<RelationalValue>], row: usize) -> Result<Self> {
        let mut fold = Self::default();
        if !matches!(source, AggregateSource::CountStar) {
            let value = &rows[row][Self::column(source)?];
            if matches!(value, RelationalValue::Null) {
                return Ok(fold);
            }
            match source {
                AggregateSource::Sum(_) => fold.total.add(value)?,
                AggregateSource::Avg(_) => fold.total.add_for_average(value)?,
                AggregateSource::Min(_) | AggregateSource::Max(_) => fold.extreme = Some(row),
                AggregateSource::Spread(..) => fold.spread = spread::Spread::of(value)?,
                _ => {}
            }
        }
        fold.count = 1;
        Ok(fold)
    }

    /// `self` followed by `next`.
    fn merge(
        self,
        next: Self,
        source: &AggregateSource,
        rows: &[Vec<RelationalValue>],
    ) -> Result<Self> {
        let extreme = match (self.extreme, next.extreme) {
            (Some(left), Some(right)) => {
                let column = Self::column(source)?;
                let ordering = compare_values(&rows[left][column], &rows[right][column])
                    .ok_or_else(|| invalid("MIN/MAX values are not comparable"))?;
                let replaced = if matches!(source, AggregateSource::Min(_)) {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
                Some(if ordering == replaced { right } else { left })
            }
            (left, right) => left.or(right),
        };
        Ok(Self {
            count: self.count + next.count,
            total: merge_totals(self.total, next.total)?,
            extreme,
            spread: self.spread.merge(next.spread),
        })
    }

    fn finish(
        self,
        source: &AggregateSource,
        rows: &[Vec<RelationalValue>],
    ) -> Result<RelationalValue> {
        Ok(match source {
            AggregateSource::Sum(_) => self.total.sum(),
            AggregateSource::Avg(_) => self.total.average(self.count)?,
            AggregateSource::Min(_) | AggregateSource::Max(_) => {
                let column = Self::column(source)?;
                self.extreme
                    .map_or(RelationalValue::Null, |row| rows[row][column].clone())
            }
            AggregateSource::Spread(_, kind) => self.spread.finish(*kind)?,
            _ => RelationalValue::Integer(self.count as i64),
        })
    }
}

/// The one place where running totals meet the NUMERIC arithmetic.
fn merge_totals(mut left: decimal::Total, right: decimal::Total) -> Result<decimal::Total> {
    let value = right.sum();
    if !matches!(value, RelationalValue::Null) {
        left.add(&value)?;
    }
    Ok(left)
}

fn output_name(expression: &Expr, alias: Option<&Ident>) -> String {
    match (alias, expression) {
        (Some(name), _) | (None, Expr::Identifier(name)) => normalize_ident(&name.value),
        (None, Expr::CompoundIdentifier(names)) => names
            .last()
            .map(|name| normalize_ident(&name.value))
            .unwrap_or_default(),
        (None, Expr::Subquery(_)) => "subquery".to_string(),
        (None, _) => projection_default_name(expression),
    }
}

/// The select list with every wildcard spelled out.
fn select_items(select: &Select, sources: &[QueryColumn]) -> Result<Vec<Slot>> {
    let column = |column: &QueryColumn| {
        let name = [&column.qualifier, &column.name].map(|part| Ident::new(part.clone()));
        (Expr::CompoundIdentifier(name.into()), None)
    };
    let mut items = Vec::new();
    for item in &select.projection {
        match item {
            SelectItem::UnnamedExpr(expression) => items.push((expression.clone(), None)),
            SelectItem::ExprWithAlias { expr, alias } => {
                items.push((expr.clone(), Some(alias.clone())));
            }
            SelectItem::Wildcard(_) => items.extend(sources.iter().map(column)),
            SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(name), _) => {
                let qualifier = normalize_name(name);
                let start = items.len();
                items.extend(
                    sources
                        .iter()
                        .filter(|column| column.qualifier == qualifier)
                        .map(column),
                );
                if items.len() == start {
                    return Err(invalid(format!("unknown table or alias {qualifier}")));
                }
            }
            _ => {
                return Err(unsupported(
                    "projection expression is outside relational v1",
                ));
            }
        }
    }
    Ok(items)
}

/// Runs a query whose select list or ORDER BY calls window functions. The
/// caller has materialized its CTEs into `state`.
pub(super) fn execute(
    state: &RelationalState,
    snapshot: u64,
    query: &Query,
    select: &Select,
    parameters: &[RelationalValue],
) -> Result<SqlResult> {
    let misplaced = |clause: &str| invalid(format!("window functions are not allowed in {clause}"));
    if select.selection.as_ref().is_some_and(contains) {
        return Err(misplaced("WHERE"));
    }
    if select.having.as_ref().is_some_and(contains) {
        return Err(misplaced("HAVING"));
    }
    let distinct = match &select.distinct {
        None | Some(Distinct::All) => false,
        Some(Distinct::Distinct) => true,
        Some(Distinct::On(_)) => {
            return Err(unsupported(
                "DISTINCT ON with window functions is outside relational v1",
            ));
        }
    };
    let mut sources = Vec::new();
    for from in &select.from {
        sources.extend(query_source(state, &from.relation)?.1);
        for join in &from.joins {
            sources.extend(query_source(state, &join.relation)?.1);
        }
    }

    // Ordinals and aliases in GROUP BY name the select list, which the inner
    // query replaces, so they are resolved first.
    let GroupByExpr::Expressions(groups, modifiers) = &select.group_by else {
        return Err(unsupported("GROUP BY ALL is outside the current profile"));
    };
    let mut inner_groups = Vec::with_capacity(groups.len());
    for group in group_by_expressions(groups, select, &sources)? {
        if contains(group) {
            return Err(misplaced("GROUP BY"));
        }
        inner_groups.push(match group {
            // A bare literal would be read as an ordinal again.
            Expr::Value(_) => Expr::Nested(Box::new(group.clone())),
            _ => group.clone(),
        });
    }

    // [1] The values to compute per row: the select list, then sort keys that
    // are not in it.
    let items = select_items(select, &sources)?;
    let names = items
        .iter()
        .map(|(expression, alias)| output_name(expression, alias.as_ref()))
        .collect::<Vec<_>>();
    let mut evaluated = items
        .iter()
        .map(|(expression, _)| expression)
        .collect::<Vec<_>>();
    let mut ordering = Vec::new();
    if let Some(order_by) = &query.order_by {
        if order_by.interpolate.is_some() {
            return Err(unsupported("ORDER BY INTERPOLATE is outside relational v1"));
        }
        let OrderByKind::Expressions(expressions) = &order_by.kind else {
            return Err(unsupported("ORDER BY ALL is outside relational v1"));
        };
        for item in expressions {
            let named = match &item.expr {
                Expr::Identifier(name) => {
                    let name = normalize_ident(&name.value);
                    (0..names.len())
                        .filter(|&index| names[index] == name)
                        .collect::<Vec<_>>()
                }
                _ => Vec::new(),
            };
            let index = match (order_by_ordinal(&item.expr, names.len())?, named.as_slice()) {
                (Some(index), _) | (None, &[index]) => index,
                (None, []) => match evaluated.iter().position(|known| **known == item.expr) {
                    Some(index) => index,
                    None if distinct => {
                        return Err(invalid(
                            "for SELECT DISTINCT, ORDER BY expressions must appear in select list",
                        ));
                    }
                    None => {
                        evaluated.push(&item.expr);
                        evaluated.len() - 1
                    }
                },
                (None, _) => {
                    return Err(invalid(format!("ambiguous ORDER BY output {}", item.expr)));
                }
            };
            ordering.push(order_specification(item, index)?);
        }
    }

    // [2] The inner query, without its windows.
    let mut slots = Vec::new();
    let mut expressions = Vec::new();
    for (expression, alias) in &items {
        if !contains(expression) && !is_constant(expression) {
            add_slot(&mut slots, expression, alias.as_ref());
        }
    }
    for &expression in &evaluated {
        collect(expression, &mut slots, &mut expressions);
    }
    let calls = expressions
        .iter()
        .map(|&expression| Call::parse(expression, select))
        .collect::<Result<Vec<_>>>()?;
    for input in calls.iter().flat_map(Call::inputs) {
        add_slot(&mut slots, input, None);
    }
    if slots.is_empty() {
        // `ROW_NUMBER() OVER ()` needs the rows but none of their values.
        let one = Expr::value(Value::Number("1".into(), false));
        slots.push((Expr::Nested(Box::new(one)), None));
    }
    let mut inner_select = select.clone();
    inner_select.distinct = None;
    inner_select.named_window.clear();
    inner_select.group_by = GroupByExpr::Expressions(inner_groups, modifiers.clone());
    inner_select.projection = slots
        .iter()
        .cloned()
        .map(|(expr, alias)| match alias {
            Some(alias) => SelectItem::ExprWithAlias { expr, alias },
            None => SelectItem::UnnamedExpr(expr),
        })
        .collect();
    // Anything left would send the inner query back here for ever.
    if contains(&inner_select) {
        return Err(invalid(
            "window functions are only allowed in the select list and ORDER BY",
        ));
    }
    let mut inner = query.clone();
    inner.with = None;
    inner.order_by = None;
    inner.limit_clause = None;
    *inner.body = SetExpr::Select(Box::new(inner_select));
    let SqlResult::Rows {
        column_types,
        mut rows,
        ..
    } = execute_query(state, snapshot, &inner, parameters)?
    else {
        return Err(unsupported("window functions require a read-only query"));
    };

    // [3] One more column per window call.
    let mut charged = 0;
    for row in &rows {
        check_sql_cancelled()?;
        charge_query_state(&mut charged, kept_row_bytes(row))?;
    }
    let mut leaves = slots
        .into_iter()
        .map(|(expression, _)| expression)
        .zip(column_types)
        .collect::<Vec<Leaf>>();
    for (expression, call) in expressions.iter().zip(&calls) {
        let window = Window::plan(call, &leaves, parameters)?;
        let values = window.evaluate(&rows, charged)?;
        charge_query_state(&mut charged, kept_row_bytes(&values))?;
        for (row, value) in rows.iter_mut().zip(values) {
            row.push(value);
        }
        leaves.push(((*expression).clone(), window.data_type));
    }

    // [4] The select list, DISTINCT, ORDER BY and LIMIT.
    let planning = LeafRow {
        leaves: &leaves,
        row: None,
    };
    let plans = evaluated
        .iter()
        .map(|expression| {
            Ok(match position(&leaves, expression) {
                Some(index) => (Some(index), leaves[index].1.clone()),
                None => (
                    None,
                    scalar::scalar_type(expression, &planning, parameters)?
                        .unwrap_or(RelationalType::Text),
                ),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut output = Vec::with_capacity(rows.len());
    for row in rows {
        check_sql_cancelled()?;
        let source = LeafRow {
            leaves: &leaves,
            row: Some(&row),
        };
        output.push(
            evaluated
                .iter()
                .zip(&plans)
                .map(|(expression, (leaf, data_type))| match leaf {
                    Some(index) => Ok(row[*index].clone()),
                    None => scalar::assign(
                        scalar::value(expression, Some(data_type), &source, parameters)?,
                        data_type,
                    ),
                })
                .collect::<Result<Vec<_>>>()?,
        );
    }
    if distinct {
        deduplicate_rows(&mut output);
    }
    output.sort_by(|left, right| compare_query_order(left, 0, right, 0, &ordering));
    let (limit, offset) = aggregate_limit_offset(&query.limit_clause)?;
    let width = names.len();
    Ok(SqlResult::Rows {
        columns: names,
        column_types: plans
            .into_iter()
            .take(width)
            .map(|(_, data_type)| data_type)
            .collect(),
        rows: output
            .into_iter()
            .skip(offset)
            .take(limit.unwrap_or(usize::MAX))
            .map(|mut row| {
                row.truncate(width);
                row
            })
            .collect(),
    })
}
