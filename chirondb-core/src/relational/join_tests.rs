//! JOIN semantics against PostgreSQL's, and the memory a join may hold.
use super::*;

fn open() -> (tempfile::TempDir, Arc<RelationalEngine>) {
    let directory = tempfile::tempdir().unwrap();
    let engine = RelationalEngine::open(
        directory.path(),
        TransactionJournal::open(directory.path()).unwrap(),
    )
    .unwrap();
    (directory, engine)
}

fn execute(engine: &RelationalEngine, sql: &str) -> Result<Vec<Vec<RelationalValue>>> {
    let request = SqlExecutionRequest {
        statements: vec![crate::SqlStatementRequest {
            sql: sql.into(),
            parameters: Vec::new(),
        }],
        idempotency_key: None,
        retry_id: None,
    };
    let response = engine.execute(request)?.response;
    Ok(match &response.results[0] {
        SqlResult::Rows { rows, .. } => rows.clone(),
        _ => Vec::new(),
    })
}

fn run(engine: &RelationalEngine, sql: &str) {
    execute(engine, sql).unwrap_or_else(|error| panic!("{sql}: {error}"));
}

/// Rows as text, `-` for NULL, one string per row.
fn rows(engine: &RelationalEngine, sql: &str) -> Vec<String> {
    execute(engine, sql)
        .unwrap_or_else(|error| panic!("{sql}: {error}"))
        .iter()
        .map(|row| {
            row.iter()
                .map(|value| match value {
                    RelationalValue::Null => "-".to_string(),
                    RelationalValue::Integer(value) => value.to_string(),
                    RelationalValue::Text(value) | RelationalValue::Decimal(value) => value.clone(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

fn fail(engine: &RelationalEngine, sql: &str) -> String {
    match execute(engine, sql) {
        Ok(rows) => panic!("{sql} must fail, returned {rows:?}"),
        Err(error) => error.to_string(),
    }
}

/// `a` and `b` share keys 1 (twice in `b`) and 2, each has a key of its own
/// (3 and 4) and a NULL key.
fn pair() -> (tempfile::TempDir, Arc<RelationalEngine>) {
    let (directory, engine) = open();
    for sql in [
        "CREATE TABLE a (id INTEGER PRIMARY KEY, k INTEGER, tag TEXT)",
        "CREATE TABLE b (id INTEGER PRIMARY KEY, k BIGINT, tag TEXT)",
        "INSERT INTO a VALUES (1, 1, 'x'), (2, 2, 'y'), (3, 3, NULL), (4, NULL, NULL)",
        "INSERT INTO b VALUES (10, 1, 'x'), (11, 1, 'z'), (12, 2, NULL), (13, 4, 'w'), (14, NULL, NULL)",
    ] {
        run(&engine, sql);
    }
    (directory, engine)
}

#[test]
fn every_join_type_follows_postgresql_on_null_and_duplicate_keys() {
    let (_directory, engine) = pair();
    let joined = |join: &str| {
        rows(
            &engine,
            &format!("SELECT a.id, b.id FROM a {join} b ON a.k = b.k ORDER BY a.id, b.id"),
        )
    };
    let inner = ["1 10", "1 11", "2 12"];
    assert_eq!(joined("JOIN"), inner);
    assert_eq!(joined("INNER JOIN"), inner);
    assert_eq!(joined("LEFT JOIN"), ["1 10", "1 11", "2 12", "3 -", "4 -"]);
    assert_eq!(
        joined("RIGHT JOIN"),
        ["1 10", "1 11", "2 12", "- 13", "- 14"]
    );
    assert_eq!(
        joined("FULL OUTER JOIN"),
        ["1 10", "1 11", "2 12", "3 -", "4 -", "- 13", "- 14"]
    );
    assert_eq!(rows(&engine, "SELECT COUNT(*) FROM a CROSS JOIN b"), ["20"]);
    // Operands may be written either way round.
    assert_eq!(
        rows(
            &engine,
            "SELECT a.id, b.id FROM a JOIN b ON b.k = a.k ORDER BY b.id"
        ),
        inner
    );
}

#[test]
fn several_conditions_and_the_null_safe_form_match_as_one_key() {
    let (_directory, engine) = pair();
    assert_eq!(
        rows(
            &engine,
            "SELECT a.id, b.id FROM a JOIN b ON a.k = b.k AND a.tag = b.tag"
        ),
        ["1 10"]
    );
    // NULL matches NULL, and not the sentinel's own value.
    run(&engine, "INSERT INTO b VALUES (15, 0, '')");
    assert_eq!(
        rows(
            &engine,
            "SELECT a.id, b.id FROM a FULL OUTER JOIN b ON COALESCE(a.k, 0) = COALESCE(b.k, 0) AND (a.k IS NULL) = (b.k IS NULL) AND COALESCE(a.tag, '') = COALESCE(b.tag, '') AND (a.tag IS NULL) = (b.tag IS NULL) ORDER BY a.id, b.id"
        ),
        ["1 10", "2 -", "3 -", "4 14", "- 11", "- 12", "- 13", "- 15"]
    );
}

#[test]
fn a_failed_extra_condition_leaves_an_outer_row_unmatched() {
    let (_directory, engine) = pair();
    let joined = |join: &str, on: &str| {
        rows(
            &engine,
            &format!("SELECT a.id, b.id FROM a {join} b ON {on} ORDER BY a.id, b.id"),
        )
    };
    // On both sources, on the joined one only, and on the preserved one only.
    assert_eq!(
        joined("LEFT JOIN", "a.k = b.k AND a.id + 9 < b.id"),
        ["1 11", "2 12", "3 -", "4 -"]
    );
    assert_eq!(
        joined("LEFT JOIN", "a.k = b.k AND b.tag = 'z'"),
        ["1 11", "2 -", "3 -", "4 -"]
    );
    assert_eq!(
        joined("LEFT JOIN", "a.k = b.k AND a.tag = 'y'"),
        ["1 -", "2 12", "3 -", "4 -"]
    );
    assert_eq!(
        joined("RIGHT JOIN", "a.k = b.k AND b.tag = 'z'"),
        ["1 11", "- 10", "- 12", "- 13", "- 14"]
    );
    assert_eq!(
        joined("FULL JOIN", "a.k = b.k AND b.tag = 'z'"),
        ["1 11", "2 -", "3 -", "4 -", "- 10", "- 12", "- 13", "- 14"]
    );
    // No equality between the sources: a nested loop.
    assert_eq!(
        joined("LEFT JOIN", "a.k > b.k"),
        ["1 -", "2 10", "2 11", "3 10", "3 11", "3 12", "4 -"]
    );
    assert_eq!(joined("JOIN", "TRUE").len(), 20);
}

#[test]
fn full_joins_chain_on_the_coalesced_key() {
    let (_directory, engine) = pair();
    run(
        &engine,
        "CREATE TABLE c (id INTEGER PRIMARY KEY, k INTEGER)",
    );
    run(
        &engine,
        "INSERT INTO c VALUES (20, 3), (21, 4), (22, 5), (23, 1)",
    );
    assert_eq!(
        rows(
            &engine,
            "SELECT COALESCE(a.k, b.k, c.k) AS k, a.id, b.id, c.id FROM a FULL OUTER JOIN b ON a.k = b.k FULL OUTER JOIN c ON COALESCE(a.k, b.k) = c.k ORDER BY a.id, b.id, c.id"
        ),
        [
            "1 1 10 23",
            "1 1 11 23",
            "2 2 12 -",
            "3 3 - 20",
            "- 4 - -",
            "4 - 13 21",
            "- - 14 -",
            "5 - - 22"
        ]
    );
    // A row only the first join preserved is dropped by a later inner join.
    assert_eq!(
        rows(
            &engine,
            "SELECT a.id, b.id, c.id FROM a RIGHT JOIN b ON a.k = b.k JOIN c ON b.k = c.k ORDER BY b.id"
        ),
        ["1 10 23", "1 11 23", "- 13 21"]
    );
    // The same chain over CTEs, aggregated: the multi-fact shape.
    assert_eq!(
        rows(
            &engine,
            "WITH x AS (SELECT k, COUNT(*) AS n FROM a GROUP BY k), y AS (SELECT k, COUNT(*) AS n FROM b GROUP BY k) SELECT COALESCE(x.k, y.k) AS k, SUM(x.n), SUM(y.n) FROM x FULL OUTER JOIN y ON COALESCE(x.k, 0) = COALESCE(y.k, 0) AND (x.k IS NULL) = (y.k IS NULL) GROUP BY COALESCE(x.k, y.k) ORDER BY k"
        ),
        ["1 1 2", "2 1 1", "3 1 -", "4 - 1", "- 1 1"]
    );
}

#[test]
fn where_above_an_outer_join_sees_the_null_extended_rows() {
    let (_directory, engine) = pair();
    assert_eq!(
        rows(
            &engine,
            "SELECT a.id FROM a LEFT JOIN b ON a.k = b.k WHERE b.id IS NULL ORDER BY a.id"
        ),
        ["3", "4"]
    );
    assert_eq!(
        rows(
            &engine,
            "SELECT b.id FROM a RIGHT JOIN b ON a.k = b.k WHERE a.id IS NULL ORDER BY b.id"
        ),
        ["13", "14"]
    );
}

#[test]
fn filtering_a_source_early_equals_filtering_the_joined_rows() {
    let (_directory, engine) = pair();
    // Each pair is one condition: the first form may filter its source's scan
    // (the primary keys through an index), the second reads both sources and
    // cannot.
    let conditions = [
        ("a.k = 1", "(a.k = 1 OR (a.k = 1 AND b.id = -1))"),
        ("a.id = 1", "(a.id = 1 OR (a.id = 1 AND b.id = -1))"),
        ("b.k = 1", "(b.k = 1 OR (b.k = 1 AND a.id = -1))"),
        (
            "b.id IN (10, 13)",
            "(b.id IN (10, 13) OR (b.id = 10 AND a.id = -1))",
        ),
        (
            "a.tag IS NULL",
            "(a.tag IS NULL OR (a.tag IS NULL AND b.id = -1))",
        ),
        (
            "b.tag IS NULL",
            "(b.tag IS NULL OR (b.tag IS NULL AND a.id = -1))",
        ),
    ];
    for join in ["JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN"] {
        for (early, late) in conditions {
            let select = |condition: &str| {
                rows(
                    &engine,
                    &format!(
                        "SELECT a.id, b.id FROM a {join} b ON a.k = b.k WHERE {condition} ORDER BY a.id, b.id"
                    ),
                )
            };
            assert_eq!(select(early), select(late), "{join} WHERE {early}");
        }
    }
    // A bad column is reported even when another condition leaves no row.
    let error = fail(
        &engine,
        "SELECT a.id FROM a JOIN b ON a.k = b.k WHERE a.id = -1 AND b.missing = 1",
    );
    assert!(error.contains("unknown column b.missing"), "{error}");
    let error = fail(
        &engine,
        "SELECT a.id FROM a JOIN b ON a.k = b.k WHERE a.id = -1 AND tag = 'x'",
    );
    assert!(error.contains("ambiguous column tag"), "{error}");
}

#[test]
fn numbers_of_different_types_join_by_value() {
    let (_directory, engine) = open();
    for sql in [
        "CREATE TABLE l (id INTEGER PRIMARY KEY, d NUMERIC(10,2), i SMALLINT)",
        "CREATE TABLE r (id INTEGER PRIMARY KEY, d NUMERIC(12,4), f DOUBLE PRECISION, t TEXT)",
        "INSERT INTO l VALUES (1, 1.0, 1), (2, 2.50, 2)",
        "INSERT INTO r VALUES (10, 1.0000, 1.0, 'a'), (11, 2.5, 2.5, 'b'), (12, 2, 2.0, 'c')",
    ] {
        run(&engine, sql);
    }
    let joined = |on: &str| {
        rows(
            &engine,
            &format!("SELECT l.id, r.id FROM l JOIN r ON {on} ORDER BY l.id"),
        )
    };
    assert_eq!(joined("l.d = r.d"), ["1 10", "2 11"]);
    assert_eq!(joined("l.i = r.d"), ["1 10", "2 12"]);
    assert_eq!(joined("l.i = r.f"), ["1 10", "2 12"]);
    assert_eq!(joined("l.d = r.f"), ["1 10", "2 11"]);
    let error = fail(&engine, "SELECT l.id FROM l JOIN r ON l.i = r.t");
    assert!(
        error.contains("JOIN columns must have the same type"),
        "{error}"
    );
}

#[test]
fn a_date_joins_a_timestamp_at_its_midnight() {
    let (_directory, engine) = open();
    for sql in [
        "CREATE TABLE days (id INTEGER PRIMARY KEY, day DATE)",
        "CREATE TABLE moments (id INTEGER PRIMARY KEY, at TIMESTAMPTZ)",
        "INSERT INTO days VALUES (1, '2026-01-31'), (2, '2026-02-01'), (3, NULL)",
        "INSERT INTO moments VALUES (10, '2026-02-01 00:00:00+00'), \
         (11, '2026-02-01 07:00:00+07'), (12, '2026-01-31 10:00:00+00')",
    ] {
        run(&engine, sql);
    }
    assert_eq!(
        rows(
            &engine,
            "SELECT d.id, m.id FROM days d JOIN moments m ON d.day = m.at ORDER BY m.id",
        ),
        ["2 10", "2 11"]
    );
    assert_eq!(
        rows(
            &engine,
            "SELECT d.id, m.id FROM moments m JOIN days d \
             ON DATE_TRUNC('month', m.at) = d.day + INTERVAL '1 day' ORDER BY m.id",
        ),
        ["1 10", "1 11"]
    );
}

#[test]
fn a_join_reads_only_tables_that_authorization_saw() {
    let (_directory, engine) = pair();
    for join in ["JOIN", "RIGHT JOIN", "FULL JOIN"] {
        let analysis = RelationalEngine::analyze_statement(&format!(
            "SELECT a.id FROM a {join} b ON a.k = b.k"
        ))
        .unwrap();
        assert_eq!(analysis.tables, ["a", "b"]);
    }
    let analysis = RelationalEngine::analyze_statement("SELECT a.id FROM a CROSS JOIN b").unwrap();
    assert_eq!(analysis.tables, ["a", "b"]);
    // Tables of a subquery in ON are not collected for authorization, so no
    // form of it may run.
    run(&engine, "CREATE TABLE secret (id INTEGER PRIMARY KEY)");
    run(&engine, "INSERT INTO secret VALUES (1)");
    for on in [
        "a.k = b.k AND EXISTS (SELECT id FROM secret)",
        "a.k IN (SELECT id FROM secret)",
        "a.k = (SELECT id FROM secret)",
        "COALESCE((SELECT id FROM secret), 0) = b.k",
    ] {
        let error = fail(&engine, &format!("SELECT a.id FROM a LEFT JOIN b ON {on}"));
        assert!(error.contains("subqueries in JOIN ON"), "{on}: {error}");
    }
    for from in ["a JOIN b USING (k)", "a NATURAL JOIN b"] {
        let error = fail(&engine, &format!("SELECT a.id FROM {from}"));
        assert!(error.contains("JOIN requires an ON"), "{from}: {error}");
    }
}

#[test]
fn an_aggregate_over_a_join_holds_neither_the_fact_table_nor_the_joined_rows() {
    const FACTS: usize = 1_200;
    const PARTNERS: usize = 100;
    let (_directory, engine) = open();
    run(
        &engine,
        "CREATE TABLE fact (id INTEGER PRIMARY KEY, k INTEGER, n INTEGER, body TEXT)",
    );
    run(
        &engine,
        "CREATE TABLE dim (id INTEGER PRIMARY KEY, k INTEGER, label TEXT, body TEXT)",
    );
    // The fact table alone is larger than the operator budget, and so are the
    // dimension's columns that the query does not name.
    let body = "x".repeat(query_operator_budget() / (FACTS - 200));
    for start in (0..FACTS).step_by(40) {
        let values = (start..start + 40)
            .map(|id| format!("({id}, {}, 1, '{body}')", id % 4))
            .collect::<Vec<_>>()
            .join(", ");
        run(&engine, &format!("INSERT INTO fact VALUES {values}"));
    }
    let body = "y".repeat(query_operator_budget() / (4 * PARTNERS - 50));
    for start in (0..4 * PARTNERS).step_by(20) {
        let values = (start..start + 20)
            .map(|id| format!("({id}, {}, 'label {}', '{body}')", id % 4, id % 4))
            .collect::<Vec<_>>()
            .join(", ");
        run(&engine, &format!("INSERT INTO dim VALUES {values}"));
    }
    const { assert!(FACTS * PARTNERS > MAX_ROWS_PER_RESULT) };
    let per_label = FACTS / 4 * PARTNERS;
    assert_eq!(
        rows(
            &engine,
            "SELECT d.label, COUNT(*), SUM(f.n) FROM fact f JOIN dim d ON f.k = d.k GROUP BY d.label ORDER BY d.label"
        ),
        (0..4)
            .map(|key| format!("label {key} {per_label} {per_label}"))
            .collect::<Vec<_>>()
    );
    // Rows that are returned stay bounded.
    let error = fail(
        &engine,
        "SELECT f.id, d.id FROM fact f JOIN dim d ON f.k = d.k",
    );
    assert!(error.contains("SQL operator memory budget"), "{error}");
}
