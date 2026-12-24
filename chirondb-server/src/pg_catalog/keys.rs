//! `information_schema.table_constraints` and `key_column_usage`.
//!
//! `key_column_usage` also names the column a foreign key points at, in the
//! `referenced_*` columns MySQL has, so one flat query describes every key.
use super::*;
use chirondb_core::relational::RelationalCatalogSnapshot;
use chirondb_types::TableDefinition;

pub(super) const CONSTRAINTS: &[&str] = &[
    "constraint_catalog",
    "constraint_schema",
    "constraint_name",
    "table_catalog",
    "table_schema",
    "table_name",
    "constraint_type",
];
pub(super) const KEY_COLUMNS: &[&str] = &[
    "constraint_catalog",
    "constraint_schema",
    "constraint_name",
    "table_catalog",
    "table_schema",
    "table_name",
    "column_name",
    "ordinal_position",
    "referenced_table_schema",
    "referenced_table_name",
    "referenced_column_name",
];
/// Both answers come in this order, so no other ORDER BY is accepted.
const ORDER: &str = "table_name, constraint_name, ordinal_position";

struct Key<'a> {
    name: String,
    kind: &'static str,
    columns: &'a [String],
    /// The table and columns a foreign key points at.
    references: Option<(&'a str, &'a [String])>,
}

fn keys(table: &TableDefinition) -> Vec<Key<'_>> {
    let mut keys = Vec::new();
    if !table.primary_key.is_empty() {
        keys.push(Key {
            name: table
                .primary_key_name
                .clone()
                .unwrap_or_else(|| format!("{}_pkey", table.name)),
            kind: "PRIMARY KEY",
            columns: &table.primary_key,
            references: None,
        });
    }
    let named = |name: &Option<String>, columns: &[String], suffix: &str| {
        name.clone()
            .unwrap_or_else(|| format!("{}_{}_{suffix}", table.name, columns.join("_")))
    };
    keys.extend(table.unique_constraints.iter().map(|unique| Key {
        name: named(&unique.name, &unique.columns, "key"),
        kind: "UNIQUE",
        columns: &unique.columns,
        references: None,
    }));
    keys.extend(table.foreign_keys.iter().map(|foreign| Key {
        name: named(&foreign.name, &foreign.columns, "fkey"),
        kind: "FOREIGN KEY",
        columns: &foreign.columns,
        references: Some((&foreign.referenced_table, &foreign.referenced_columns)),
    }));
    keys.sort_by(|left, right| left.name.cmp(&right.name));
    keys
}

/// The most rows and name bytes `table` can add to either answer. A row holds a
/// key name, which can be made of all its columns, and two column names.
pub(super) fn bound(table: &TableDefinition) -> (usize, usize) {
    let bytes = |names: &[String]| names.iter().map(|name| name.len() + 1).sum::<usize>();
    let key = |name: &Option<String>, columns: &[String], target: usize| {
        let name = name.as_ref().map_or(0, String::len) + table.name.len() + bytes(columns) + 8;
        (
            columns.len(),
            columns.len() * (name + bytes(columns) + target),
        )
    };
    let unique = table
        .unique_constraints
        .iter()
        .map(|unique| key(&unique.name, &unique.columns, 0));
    let foreign = table.foreign_keys.iter().map(|foreign| {
        let target = foreign.referenced_table.len() + bytes(&foreign.referenced_columns);
        key(&foreign.name, &foreign.columns, target)
    });
    unique
        .chain(foreign)
        .chain([key(&table.primary_key_name, &table.primary_key, 0)])
        .fold((0, 0), |total, next| (total.0 + next.0, total.1 + next.1))
}

/// `column = 'value'` conditions joined by AND. `None` for anything else: a
/// condition that is not applied would answer with rows nobody asked for.
fn conditions<'a>(sql: &'a str, relation: &str) -> Option<Vec<(&'a str, &'a str)>> {
    let tail = sql
        .split_once(&format!(" from information_schema.{relation}"))?
        .1;
    let (filter, order) = tail.split_once(" order by ").unwrap_or((tail, ORDER));
    if !ORDER.starts_with(order.trim()) {
        return None;
    }
    let filter = filter.trim();
    if filter.is_empty() {
        return Some(Vec::new());
    }
    filter
        .strip_prefix("where ")?
        .split(" and ")
        .map(|condition| {
            let (column, value) = condition.split_once('=')?;
            let value = value.trim().strip_prefix('\'')?.strip_suffix('\'')?;
            (!value.contains('\'')).then_some((column.trim(), value))
        })
        .collect()
}

/// Rows of `relation`, or `None` when the query has a shape this view lacks.
pub(super) fn respond(
    tables: &RelationalCatalogSnapshot,
    sql: &str,
    relation: &str,
    allows: &impl Fn(&str) -> bool,
) -> Option<QueryResponse> {
    let constraints = relation == "table_constraints";
    let allowed = if constraints {
        CONSTRAINTS
    } else {
        KEY_COLUMNS
    };
    let projection = information_schema_projection(sql, relation, allowed)?;
    let conditions = conditions(sql, relation)?;
    if conditions
        .iter()
        .any(|(column, _)| !allowed.contains(column))
    {
        return None;
    }
    let mut visible = tables
        .iter()
        .filter(|table| allows(&table.name))
        .collect::<Vec<_>>();
    visible.sort_by(|left, right| left.name.cmp(&right.name));
    let mut rows = Vec::new();
    for table in visible {
        for key in keys(table) {
            let width = if constraints { 1 } else { key.columns.len() };
            for position in 0..width {
                // The name of a table the caller cannot see stays hidden.
                let target = key.references.filter(|(table, _)| allows(table));
                let value = |column: &str| match column {
                    "constraint_catalog" | "table_catalog" => Some("gaussdb".to_string()),
                    "constraint_schema" | "table_schema" => Some("public".to_string()),
                    "constraint_name" => Some(key.name.clone()),
                    "table_name" => Some(table.name.clone()),
                    "constraint_type" => Some(key.kind.to_string()),
                    "column_name" => Some(key.columns[position].clone()),
                    "ordinal_position" => Some((position + 1).to_string()),
                    "referenced_table_schema" => target.map(|_| "public".to_string()),
                    "referenced_table_name" => target.map(|(table, _)| table.to_string()),
                    "referenced_column_name" => {
                        target.and_then(|(_, columns)| columns.get(position).cloned())
                    }
                    _ => unreachable!("projection and conditions validated"),
                };
                // The query text was folded to lower case before it got here.
                if conditions.iter().all(|(column, expected)| {
                    value(column).is_some_and(|value| value.eq_ignore_ascii_case(expected))
                }) {
                    rows.push(projection.iter().map(|column| value(column)).collect());
                }
            }
        }
    }
    Some(information_schema_response(&projection, rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> (Db, tempfile::TempDir) {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        for sql in [
            "CREATE TABLE customers (id BIGINT PRIMARY KEY, email TEXT UNIQUE)",
            "CREATE TABLE orders (region TEXT, id BIGINT, customer_id BIGINT, \
             PRIMARY KEY (region, id), \
             CONSTRAINT buyer FOREIGN KEY (customer_id) REFERENCES customers (id))",
        ] {
            let request =
                serde_json::from_value(serde_json::json!({"statements": [{"sql": sql}]})).unwrap();
            db.execute_sql(request).unwrap();
        }
        (db, directory)
    }

    /// `a b | c -`, with `-` for NULL.
    fn text(response: Option<QueryResponse>) -> String {
        let Some(QueryResponse::RowSet { rows, .. }) = response else {
            panic!("expected rows");
        };
        rows.iter()
            .map(|row| {
                row.iter()
                    .map(|value| value.as_deref().unwrap_or("-"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join(" | ")
    }

    const KEYS: &str = "SELECT table_name, constraint_name, column_name, ordinal_position, \
         referenced_table_name, referenced_column_name \
         FROM information_schema.key_column_usage";

    #[test]
    fn keys_name_their_columns_and_targets() {
        let (db, _directory) = database();
        for (sql, expected) in [
            (
                "SELECT table_name, constraint_name, constraint_type \
                 FROM information_schema.table_constraints WHERE table_schema = 'public' \
                 ORDER BY table_name, constraint_name",
                "customers customers_email_key UNIQUE | customers customers_pkey PRIMARY KEY | \
                 orders buyer FOREIGN KEY | orders orders_pkey PRIMARY KEY",
            ),
            (
                "SELECT table_name FROM information_schema.table_constraints \
                 WHERE constraint_type = 'FOREIGN KEY' AND table_name = 'orders'",
                "orders",
            ),
            (
                KEYS,
                "customers customers_email_key email 1 - - | customers customers_pkey id 1 - - | \
                 orders buyer customer_id 1 customers id | orders orders_pkey region 1 - - | \
                 orders orders_pkey id 2 - -",
            ),
            (&format!("{KEYS} WHERE table_schema = 'private'"), ""),
        ] {
            assert_eq!(text(intercept(&db, sql)), expected, "{sql}");
        }
    }

    #[test]
    fn a_hidden_table_is_neither_listed_nor_named_as_a_target() {
        let (db, _directory) = database();
        assert_eq!(
            text(intercept_scoped(&db, KEYS, |table| table == "orders")),
            "orders buyer customer_id 1 - - | orders orders_pkey region 1 - - | \
             orders orders_pkey id 2 - -"
        );
    }

    #[test]
    fn a_condition_that_cannot_be_applied_is_refused() {
        let (db, _directory) = database();
        for tail in [
            "WHERE table_name <> 'orders'",
            "WHERE table_name = 'orders' OR table_name = 'customers'",
            "WHERE position = '1'",
            "k JOIN orders ON true",
            "ORDER BY column_name",
        ] {
            let sql = format!("{KEYS} {tail}");
            assert!(intercept_owned(&db, &sql, &[], |_| true).is_err(), "{sql}");
        }
    }
}
