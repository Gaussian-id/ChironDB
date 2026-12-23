//! FROM as a pipeline: the leftmost source is streamed, every joined source
//! is hashed on its ON keys, and each row that satisfies WHERE is handed to
//! the caller.
//!
//! Only the hash tables are retained, holding just the columns the query
//! names, so memory follows the joined (dimension) sources and never the
//! streamed (fact) source or the join output. A WHERE conjunct over one
//! source filters that source's scan where outer-join semantics allow it.
use super::*;
use sqlparser::ast::{Select, Visit, Visitor, visit_expressions};
use std::ops::{ControlFlow, Range};

/// Allocator, map-slot and position-list bytes of one hashed row.
const HASHED_ROW_OVERHEAD: usize = 128;

type Consume<'c> = dyn FnMut(&[RelationalValue]) -> Result<()> + 'c;

pub(super) struct JoinPlan<'a> {
    state: &'a RelationalState,
    snapshot: u64,
    parameters: &'a [RelationalValue],
    /// The whole WHERE and its probe; only a single source uses them.
    selection: Option<&'a Expr>,
    probe: Option<&'a IndexedSelectionProbe<'a>>,
    /// The columns of a joined row: every source's columns in FROM order.
    pub(super) columns: Vec<QueryColumn>,
    sources: Vec<Source<'a>>,
    /// `stages[i]` joins `sources[i + 1]` to everything before it.
    stages: Vec<Stage<'a>>,
    /// WHERE conjuncts that need the joined row.
    residual: Vec<&'a Expr>,
}

struct Source<'a> {
    table: &'a TableState,
    /// Positions of this source's columns in a joined row.
    range: Range<usize>,
    /// Source columns the query names; the others stay NULL in a joined row.
    kept: Vec<usize>,
    probe: Option<IndexedSelectionProbe<'a>>,
    /// Conjuncts every scanned row must satisfy, besides the probe's own.
    filter: Vec<&'a Expr>,
}

struct Stage<'a> {
    keep_left: bool,
    keep_right: bool,
    /// Hashed equalities: `left_keys[i] = right_keys[i]`.
    left_keys: Vec<KeyOperand<'a>>,
    right_keys: Vec<KeyOperand<'a>>,
    /// ON conjuncts tested on each candidate pair.
    residual: Vec<&'a Expr>,
}

struct KeyOperand<'a> {
    expression: &'a Expr,
    /// Position among its side's columns when the operand is a bare column.
    column: Option<usize>,
    data_type: RelationalType,
    kind: KeyKind,
}

/// How both sides of one equality are encoded, so that equal SQL values have
/// equal bytes whatever their declared types.
#[derive(Clone, Copy)]
enum KeyKind {
    Integer,
    Decimal,
    Float,
    Text,
    /// A DATE and a TIMESTAMPTZ: the date is its midnight.
    Moment,
    /// Any other type, the same on both sides.
    Same,
}

/// The hashed rows of one joined source.
#[derive(Default)]
struct Hashed {
    /// The kept columns of each row.
    rows: Vec<Vec<RelationalValue>>,
    by_key: HashMap<Vec<u8>, Vec<usize>>,
    /// Rows that found a partner; the rest are emitted by RIGHT and FULL.
    matched: Vec<bool>,
}

impl<'a> JoinPlan<'a> {
    /// Plans the FROM and WHERE of `select`, which must be the body of
    /// `query`: columns that `query` does not name are not carried. `probe`
    /// decides a WHERE conjunct of a FROM without joins.
    pub(super) fn new(
        state: &'a RelationalState,
        snapshot: u64,
        query: &Query,
        select: &'a Select,
        parameters: &'a [RelationalValue],
        probe: Option<&'a IndexedSelectionProbe<'a>>,
    ) -> Result<Self> {
        let from = &select.from[0];
        let mut columns = Vec::new();
        let mut sources = Vec::with_capacity(from.joins.len() + 1);
        for factor in
            std::iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
        {
            let (table, source_columns) = query_source(state, factor)?;
            let start = columns.len();
            columns.extend(source_columns);
            sources.push(Source {
                table,
                range: start..columns.len(),
                kept: Vec::new(),
                probe: None,
                filter: Vec::new(),
            });
        }
        let mut plan = Self {
            state,
            snapshot,
            parameters,
            selection: select.selection.as_ref(),
            probe,
            columns,
            sources,
            stages: Vec::with_capacity(from.joins.len()),
            residual: Vec::new(),
        };
        if from.joins.is_empty() {
            return Ok(plan);
        }
        plan.keep_named_columns(query, select);
        // A source WHERE may filter early: none of its rows is NULL-extended
        // later, and dropping one cannot leave a preserved partner unmatched.
        let mut filterable = vec![true];
        for join in &from.joins {
            let stage = plan.stage(join)?;
            if stage.keep_right {
                filterable.fill(false);
            }
            filterable.push(!stage.keep_left);
            plan.stages.push(stage);
        }
        plan.place_selection(&filterable)?;
        for source in &mut plan.sources {
            if let Some(probe) =
                conjunct_probe(source.table, source.filter.clone(), plan.parameters)?
            {
                source.filter = probe.residual.clone();
                source.probe = Some(probe);
            }
        }
        Ok(plan)
    }

    fn keep_named_columns(&mut self, query: &Query, select: &Select) {
        let wildcard = select.projection.iter().any(|item| {
            matches!(
                item,
                SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..)
            )
        });
        let mut names = HashSet::new();
        let _ = visit_expressions(query, |expression| {
            names.extend(expression_column_name(expression).ok());
            ControlFlow::<()>::Continue(())
        });
        for source in &mut self.sources {
            source.kept = self.columns[source.range.clone()]
                .iter()
                .enumerate()
                .filter(|(_, column)| wildcard || names.contains(&column.name))
                .map(|(index, _)| index)
                .collect();
        }
    }

    /// Plans the next join, splitting its ON into hash keys, filters on the
    /// joined source and conditions on the pair.
    fn stage(&mut self, join: &'a sqlparser::ast::Join) -> Result<Stage<'a>> {
        let (constraint, keep_left, keep_right) = match &join.join_operator {
            JoinOperator::Join(constraint) | JoinOperator::Inner(constraint) => {
                (Some(constraint), false, false)
            }
            JoinOperator::Left(constraint) | JoinOperator::LeftOuter(constraint) => {
                (Some(constraint), true, false)
            }
            JoinOperator::Right(constraint) | JoinOperator::RightOuter(constraint) => {
                (Some(constraint), false, true)
            }
            JoinOperator::FullOuter(constraint) => (Some(constraint), true, true),
            JoinOperator::CrossJoin(JoinConstraint::None) => (None, false, false),
            _ => {
                return Err(unsupported(
                    "only INNER, LEFT, RIGHT, FULL and CROSS JOIN are supported",
                ));
            }
        };
        let mut stage = Stage {
            keep_left,
            keep_right,
            left_keys: Vec::new(),
            right_keys: Vec::new(),
            residual: Vec::new(),
        };
        let mut conjuncts = Vec::new();
        match constraint {
            None => {}
            Some(JoinConstraint::On(expression)) => split_conjuncts(expression, &mut conjuncts),
            Some(_) => return Err(unsupported("JOIN requires an ON condition")),
        }
        let source = &mut self.sources[self.stages.len() + 1];
        let Range { start, end } = source.range;
        let columns = &self.columns[..end];
        for conjunct in conjuncts {
            if matches!(conjunct, Expr::Value(value) if value.value == Value::Boolean(true)) {
                continue;
            }
            let references = column_references(conjunct, columns)?
                .ok_or_else(|| unsupported("subqueries in JOIN ON are outside relational v1"))?;
            if let Some((left, right)) = equality_sides(conjunct, columns, start)? {
                let (left_columns, right_columns) = columns.split_at(start);
                let left_type = operand_type(left, left_columns, self.parameters)?;
                let right_type = operand_type(right, right_columns, self.parameters)?;
                if let (Some(left_type), Some(right_type)) = (left_type, right_type) {
                    let kind = key_kind(&left_type, &right_type)?;
                    stage.left_keys.push(KeyOperand {
                        expression: left,
                        column: query_column_index(left_columns, left).ok(),
                        data_type: left_type,
                        kind,
                    });
                    stage.right_keys.push(KeyOperand {
                        expression: right,
                        column: query_column_index(right_columns, right).ok(),
                        data_type: right_type,
                        kind,
                    });
                    continue;
                }
            }
            if !keep_right
                && !references.is_empty()
                && references.iter().all(|&index| index >= start)
            {
                // A joined row failing this never matches, and an unmatched
                // joined row is not emitted, so it need not be hashed.
                source.filter.push(conjunct);
            } else {
                stage.residual.push(conjunct);
            }
        }
        Ok(stage)
    }

    fn place_selection(&mut self, filterable: &[bool]) -> Result<()> {
        let mut conjuncts = Vec::new();
        if let Some(selection) = self.selection {
            split_conjuncts(selection, &mut conjuncts);
        }
        for conjunct in conjuncts {
            // Unknown and ambiguous columns fail here, not once a row arrives:
            // an early filter could otherwise hide them.
            let source = column_references(conjunct, &self.columns)?.and_then(|references| {
                let first = *references.first()?;
                let source = self
                    .sources
                    .iter()
                    .position(|source| source.range.contains(&first))?;
                (filterable[source]
                    && references
                        .iter()
                        .all(|index| self.sources[source].range.contains(index)))
                .then_some(source)
            });
            match source {
                Some(source) => self.sources[source].filter.push(conjunct),
                None => self.residual.push(conjunct),
            }
        }
        Ok(())
    }

    /// Hands every row that satisfies FROM and WHERE to `consume`.
    pub(super) fn for_each(&self, consume: &mut Consume<'_>) -> Result<()> {
        if self.stages.is_empty() {
            return self.scan(&self.sources[0], &mut |row| consume(&row));
        }
        let mut charged = 0;
        let mut hashed = (0..self.stages.len())
            .map(|stage| self.hash(stage, &mut charged))
            .collect::<Result<Vec<_>>>()?;
        let mut joined = Vec::with_capacity(self.columns.len());
        let base = &self.sources[0];
        self.scan(base, &mut |row| {
            joined.clear();
            base.append(base.kept.iter().map(|&column| &row[column]), &mut joined);
            self.advance(0, &mut joined, &mut hashed, &mut *consume)
        })?;
        // Rows a RIGHT or FULL join preserves go through the later joins too,
        // so stages finish in order.
        for (index, stage) in self.stages.iter().enumerate() {
            if !stage.keep_right {
                continue;
            }
            let source = &self.sources[index + 1];
            let (done, later) = hashed.split_at_mut(index + 1);
            let Hashed { rows, matched, .. } = &done[index];
            for (row, _) in rows.iter().zip(matched).filter(|(_, matched)| !**matched) {
                check_sql_cancelled()?;
                joined.clear();
                joined.resize(source.range.start, RelationalValue::Null);
                source.append(row, &mut joined);
                self.advance(index + 1, &mut joined, later, &mut *consume)?;
            }
        }
        Ok(())
    }

    /// The rows [`Self::for_each`] yields, held within the operator budget.
    pub(super) fn collect(self) -> Result<QueryRelation> {
        let mut rows = Vec::new();
        let mut charged = 0;
        if self.stages.is_empty() {
            self.scan(&self.sources[0], &mut |row| {
                charge_query_operator_row(&mut charged, &row)?;
                rows.push(row);
                Ok(())
            })?;
        } else {
            self.for_each(&mut |row| {
                charge_query_operator_row(&mut charged, row)?;
                rows.push(RowValues::copy(row)?);
                Ok(())
            })?;
        }
        Ok(QueryRelation {
            columns: self.columns,
            rows,
        })
    }

    /// Joins `row`, complete up to the stage at `index`, with that stage and
    /// the ones after it. `hashed` starts at the same stage.
    fn advance(
        &self,
        index: usize,
        row: &mut Vec<RelationalValue>,
        hashed: &mut [Hashed],
        consume: &mut Consume<'_>,
    ) -> Result<()> {
        let Some((current, later)) = hashed.split_first_mut() else {
            return if self.all_match(&self.residual, &self.columns, row)? {
                consume(row)
            } else {
                Ok(())
            };
        };
        let stage = &self.stages[index];
        let source = &self.sources[index + 1];
        let Range { start, end } = source.range;
        let Hashed {
            rows,
            by_key,
            matched,
        } = current;
        let candidates = self
            .key(&stage.left_keys, &self.columns[..start], row)?
            .and_then(|key| by_key.get(&key));
        let mut found = false;
        for &candidate in candidates.into_iter().flatten() {
            check_sql_cancelled_hot()?;
            row.truncate(start);
            source.append(&rows[candidate], row);
            if !self.all_match(&stage.residual, &self.columns[..end], row)? {
                continue;
            }
            found = true;
            matched[candidate] = true;
            self.advance(index + 1, row, later, &mut *consume)?;
        }
        if stage.keep_left && !found {
            row.truncate(start);
            row.resize(end, RelationalValue::Null);
            self.advance(index + 1, row, later, consume)?;
        }
        Ok(())
    }

    /// Reads the joined source of `stage` into a hash table. Without keys
    /// every row shares the empty key, which makes the join a nested loop.
    fn hash(&self, stage: usize, charged: &mut usize) -> Result<Hashed> {
        let source = &self.sources[stage + 1];
        let stage = &self.stages[stage];
        let mut hashed = Hashed::default();
        self.scan(source, &mut |row| {
            let key = self.key(&stage.right_keys, &self.columns[source.range.clone()], &row)?;
            if key.is_none() && !stage.keep_right {
                return Ok(());
            }
            let kept = source
                .kept
                .iter()
                .map(|&column| row[column].clone())
                .collect::<Vec<_>>();
            let heap = kept.iter().fold(0_u64, |bytes, value| {
                bytes.saturating_add(memory::value_heap_bytes(value))
            });
            charge_query_operator_bytes(
                charged,
                HASHED_ROW_OVERHEAD
                    .saturating_add(std::mem::size_of_val(kept.as_slice()))
                    .saturating_add(usize::try_from(heap).unwrap_or(usize::MAX))
                    .saturating_add(key.as_ref().map_or(0, Vec::len)),
            )?;
            if let Some(key) = key {
                hashed
                    .by_key
                    .entry(key)
                    .or_default()
                    .push(hashed.rows.len());
            }
            hashed.rows.push(kept);
            Ok(())
        })?;
        hashed.matched = vec![false; hashed.rows.len()];
        Ok(hashed)
    }

    /// The readable rows of `source` that pass its share of WHERE.
    fn scan(
        &self,
        source: &Source<'a>,
        consume: &mut dyn FnMut(RowValues) -> Result<()>,
    ) -> Result<()> {
        let columns = &self.columns[source.range.clone()];
        let probe = source.probe.as_ref().or(self.probe);
        let identity = self.state.request_identity.as_deref();
        for row in query_source_rows(source.table, self.snapshot, probe, identity)? {
            check_sql_cancelled()?;
            let row = row?;
            let matches = if self.stages.is_empty() {
                query_selection_matches(
                    self.state,
                    self.snapshot,
                    self.selection,
                    probe,
                    columns,
                    &row,
                    self.parameters,
                )?
            } else {
                self.all_match(&source.filter, columns, &row)?
            };
            if matches {
                consume(row)?;
            }
        }
        Ok(())
    }

    /// Evaluates every conjunct even after one fails, as an unsplit WHERE
    /// does, so an invalid one is reported whichever comes first.
    fn all_match(
        &self,
        conjuncts: &[&Expr],
        columns: &[QueryColumn],
        row: &[RelationalValue],
    ) -> Result<bool> {
        let mut all = true;
        for conjunct in conjuncts {
            all &= query_predicate_matches(
                self.state,
                self.snapshot,
                Some(conjunct),
                columns,
                row,
                self.parameters,
                &mut 0,
            )?;
        }
        Ok(all)
    }

    /// The encoded key of `row`; `None` when a part is NULL, which equals
    /// nothing.
    fn key(
        &self,
        operands: &[KeyOperand<'_>],
        columns: &[QueryColumn],
        row: &[RelationalValue],
    ) -> Result<Option<Vec<u8>>> {
        let mut key = Vec::new();
        for operand in operands {
            let computed;
            let value = match operand.column {
                Some(index) => &row[index],
                None => {
                    computed = scalar::value(
                        operand.expression,
                        Some(&operand.data_type),
                        &scalar::QueryScalarRow {
                            columns,
                            row: Some(row),
                        },
                        self.parameters,
                    )?;
                    &computed
                }
            };
            if matches!(value, RelationalValue::Null) {
                return Ok(None);
            }
            operand.kind.encode(value, &mut key)?;
        }
        Ok(Some(key))
    }
}

impl Source<'_> {
    /// Appends this source's columns to `joined`: `values` for the kept ones,
    /// NULL for those the query never reads.
    fn append<'v>(
        &self,
        values: impl IntoIterator<Item = &'v RelationalValue>,
        joined: &mut Vec<RelationalValue>,
    ) {
        let start = joined.len();
        joined.resize(start + self.range.len(), RelationalValue::Null);
        for (&column, value) in self.kept.iter().zip(values) {
            joined[start + column] = value.clone();
        }
    }
}

impl KeyKind {
    fn encode(self, value: &RelationalValue, key: &mut Vec<u8>) -> Result<()> {
        let mismatch = || invalid("JOIN key value does not match its type");
        let mut part = |bytes: &[u8]| {
            key.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            key.extend_from_slice(bytes);
        };
        match (self, value) {
            (Self::Integer, RelationalValue::Integer(value)) => part(&value.to_le_bytes()),
            (Self::Decimal, RelationalValue::Integer(value)) => {
                part(value_key(&RelationalValue::Decimal(value.to_string())).as_bytes());
            }
            (Self::Decimal, RelationalValue::Decimal(_)) => part(value_key(value).as_bytes()),
            (Self::Float, _) => {
                let value = match value {
                    RelationalValue::Integer(value) => *value as f64,
                    RelationalValue::Float(value) => *value,
                    RelationalValue::Decimal(value) => {
                        value.parse::<f64>().map_err(|_| mismatch())?
                    }
                    _ => return Err(mismatch()),
                };
                // -0.0 equals 0.0 but has other bits.
                let value = if value == 0.0 { 0.0 } else { value };
                part(&value.to_bits().to_le_bytes());
            }
            (Self::Text, RelationalValue::Text(value)) => part(value.as_bytes()),
            (Self::Moment, _) => {
                let at = calendar::moment(value)?.ok_or_else(mismatch)?;
                part(&at.and_utc().timestamp_micros().to_le_bytes());
            }
            // A stored date may be unpadded (`2026-1-5`).
            (Self::Same, RelationalValue::Date(value)) => part(
                chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d")
                    .map_err(|_| mismatch())?
                    .to_string()
                    .as_bytes(),
            ),
            (Self::Same, _) => part(value_key(value).as_bytes()),
            _ => return Err(mismatch()),
        }
        Ok(())
    }
}

fn key_kind(left: &RelationalType, right: &RelationalType) -> Result<KeyKind> {
    let integer = |data_type: &RelationalType| {
        matches!(
            data_type,
            RelationalType::SmallInt | RelationalType::Integer | RelationalType::BigInt
        )
    };
    let float = |data_type: &RelationalType| {
        matches!(data_type, RelationalType::Real | RelationalType::Float)
    };
    let number = |data_type: &RelationalType| {
        integer(data_type)
            || float(data_type)
            || matches!(data_type, RelationalType::Decimal { .. })
    };
    let text = |data_type: &RelationalType| {
        matches!(
            data_type,
            RelationalType::Text | RelationalType::Varchar { .. }
        )
    };
    let moment = |data_type: &RelationalType| {
        matches!(
            data_type,
            RelationalType::Date | RelationalType::TimestampUtc
        )
    };
    Ok(if integer(left) && integer(right) {
        KeyKind::Integer
    } else if number(left) && number(right) {
        if float(left) || float(right) {
            KeyKind::Float
        } else {
            KeyKind::Decimal
        }
    } else if text(left) && text(right) {
        KeyKind::Text
    } else if left == right {
        KeyKind::Same
    } else if moment(left) && moment(right) {
        KeyKind::Moment
    } else {
        return Err(invalid("JOIN columns must have the same type"));
    })
}

/// The static type of one side of an equality over that side's `columns`.
fn operand_type(
    expression: &Expr,
    columns: &[QueryColumn],
    parameters: &[RelationalValue],
) -> Result<Option<RelationalType>> {
    scalar::scalar_type(
        expression,
        &scalar::QueryScalarRow { columns, row: None },
        parameters,
    )
}

/// The `(left, right)` operands of an equality between an expression over the
/// columns before `start` and one over the columns from `start` on.
fn equality_sides<'e>(
    conjunct: &'e Expr,
    columns: &[QueryColumn],
    start: usize,
) -> Result<Option<(&'e Expr, &'e Expr)>> {
    let Expr::BinaryOp {
        left,
        op: BinaryOperator::Eq,
        right,
    } = conjunct
    else {
        return Ok(None);
    };
    // Some(true) when every column is from the joined source, Some(false)
    // when none is, None when mixed or absent.
    let side = |expression: &Expr| -> Result<Option<bool>> {
        let references = column_references(expression, columns)?.unwrap_or_default();
        let joined = references.first().map(|&index| index >= start);
        Ok(joined.filter(|joined| references.iter().all(|&index| (index >= start) == *joined)))
    };
    Ok(match (side(left)?, side(right)?) {
        (Some(false), Some(true)) => Some((&**left, &**right)),
        (Some(true), Some(false)) => Some((&**right, &**left)),
        _ => None,
    })
}

/// Positions in `columns` of the columns `expression` reads, or `None` when
/// it contains a subquery, whose columns are not all this query's. An unknown
/// or ambiguous column is an error.
fn column_references(expression: &Expr, columns: &[QueryColumn]) -> Result<Option<Vec<usize>>> {
    struct References<'c> {
        columns: &'c [QueryColumn],
        found: Vec<usize>,
    }
    impl Visitor for References<'_> {
        type Break = Option<GaussError>;

        fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<Self::Break> {
            ControlFlow::Break(None)
        }

        fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
            if matches!(
                expression,
                Expr::Identifier(_) | Expr::CompoundIdentifier(_)
            ) {
                match query_column_index(self.columns, expression) {
                    Ok(index) => self.found.push(index),
                    Err(error) => return ControlFlow::Break(Some(error)),
                }
            }
            ControlFlow::Continue(())
        }
    }
    let mut references = References {
        columns,
        found: Vec::new(),
    };
    match expression.visit(&mut references) {
        ControlFlow::Continue(()) => Ok(Some(references.found)),
        ControlFlow::Break(None) => Ok(None),
        ControlFlow::Break(Some(error)) => Err(error),
    }
}
