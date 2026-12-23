//! Derived tables: `FROM (SELECT ...) alias`.
//!
//! Each one becomes a CTE of the query it appears in, so it is evaluated once,
//! in the statement's snapshot, under the limits every CTE has.
use super::*;
use sqlparser::ast::{Cte, Ident, TableAlias, With, helpers::attached_token::AttachedToken};

/// Marks the internal names, which look like `\0alias\0index`.
const MARK: char = '\0';

/// `query` with its derived tables lifted into its WITH clause, or `None`
/// when it has none. The user's alias stays the column qualifier.
pub(super) fn rewrite(query: &Query) -> Result<Option<Query>> {
    let is_derived = |factor: &TableFactor| matches!(factor, TableFactor::Derived { .. });
    let SetExpr::Select(select) = query.body.as_ref() else {
        return Ok(None);
    };
    if !select.from.iter().any(|from| {
        is_derived(&from.relation) || from.joins.iter().any(|join| is_derived(&join.relation))
    }) {
        return Ok(None);
    }
    let mut query = query.clone();
    let mut lifted = Vec::new();
    if let SetExpr::Select(select) = query.body.as_mut() {
        for from in &mut select.from {
            lift(&mut from.relation, &mut lifted)?;
            for join in &mut from.joins {
                lift(&mut join.relation, &mut lifted)?;
            }
        }
    }
    match &mut query.with {
        Some(with) => with.cte_tables.extend(lifted),
        None => {
            query.with = Some(With {
                with_token: AttachedToken::empty(),
                recursive: false,
                cte_tables: lifted,
            });
        }
    }
    Ok(Some(query))
}

fn lift(factor: &mut TableFactor, lifted: &mut Vec<Cte>) -> Result<()> {
    let TableFactor::Derived {
        lateral,
        subquery,
        alias,
        sample,
    } = factor
    else {
        return Ok(());
    };
    if *lateral || sample.is_some() {
        return Err(unsupported(
            "LATERAL and sampled derived tables are outside relational v1",
        ));
    }
    let alias = alias
        .take()
        .ok_or_else(|| invalid("subquery in FROM must have an alias"))?;
    let name = Ident::new(format!(
        "{MARK}{}{MARK}{}",
        normalize_ident(&alias.name.value),
        lifted.len()
    ));
    lifted.push(Cte {
        alias: TableAlias {
            name: name.clone(),
            ..alias.clone()
        },
        query: subquery.clone(),
        from: None,
        materialized: None,
        closing_paren_token: AttachedToken::empty(),
    });
    *factor = TableFactor::Table {
        name: ObjectName::from(name),
        alias: Some(TableAlias {
            columns: Vec::new(),
            at: None,
            ..alias
        }),
        args: None,
        with_hints: Vec::new(),
        version: None,
        with_ordinality: false,
        partitions: Vec::new(),
        json_path: None,
        sample: None,
        index_directives: Vec::new(),
        inheritance: None,
    };
    Ok(())
}

/// How an error names a WITH entry: internal names must not reach the user.
pub(super) fn relation_label(name: &str) -> String {
    match name.strip_prefix(MARK) {
        Some(internal) => format!(
            "derived table {}",
            internal.split(MARK).next().unwrap_or_default()
        ),
        None => format!("CTE {name}"),
    }
}
