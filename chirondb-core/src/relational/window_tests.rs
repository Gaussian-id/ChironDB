//! Window functions and derived tables. Expected values follow PostgreSQL.
use super::*;
use crate::security::{
    Classification, IdentityAuthority, PrincipalRecord, ScopeGrant, SubjectAttributes,
};
use std::collections::BTreeSet;

fn request(sql: &str) -> SqlExecutionRequest {
    SqlExecutionRequest {
        statements: vec![crate::SqlStatementRequest {
            sql: sql.into(),
            parameters: Vec::new(),
        }],
        idempotency_key: None,
        retry_id: None,
    }
}

fn open() -> (tempfile::TempDir, Arc<RelationalEngine>) {
    let directory = tempfile::tempdir().unwrap();
    let engine = RelationalEngine::open(
        directory.path(),
        TransactionJournal::open(directory.path()).unwrap(),
    )
    .unwrap();
    (directory, engine)
}

/// Days 2 and 2 of `east` are ties, and its last amount is NULL.
fn sales() -> (tempfile::TempDir, Arc<RelationalEngine>) {
    let (directory, engine) = open();
    for sql in [
        "CREATE TABLE sales (id BIGINT PRIMARY KEY, region TEXT, day BIGINT, amount BIGINT)",
        "INSERT INTO sales VALUES (1, 'east', 1, 10), (2, 'east', 2, 20), (3, 'east', 2, 20), \
         (4, 'east', 3, NULL), (5, 'west', 1, 5), (6, 'west', 2, 30)",
    ] {
        engine.execute(request(sql)).unwrap();
    }
    (directory, engine)
}

fn result(engine: &RelationalEngine, sql: &str) -> (Vec<String>, Vec<Vec<RelationalValue>>) {
    let execution = engine
        .execute(request(sql))
        .unwrap_or_else(|error| panic!("{sql}: {error}"));
    match &execution.response.results[0] {
        SqlResult::Rows { columns, rows, .. } => (columns.clone(), rows.clone()),
        other => panic!("{sql}: {other:?}"),
    }
}

/// The rows as text: `1 east | 2 -`, with `-` for NULL.
fn rows(engine: &RelationalEngine, sql: &str) -> String {
    result(engine, sql)
        .1
        .iter()
        .map(|row| {
            row.iter()
                .map(|value| match value {
                    RelationalValue::Null => "-".to_string(),
                    RelationalValue::Integer(value) => value.to_string(),
                    RelationalValue::Float(value) => value.to_string(),
                    RelationalValue::Text(value) => value.clone(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn check(engine: &RelationalEngine, cases: &[(&str, &str)]) {
    for (sql, expected) in cases {
        assert_eq!(rows(engine, sql), *expected, "{sql}");
    }
}

fn fails(engine: &RelationalEngine, sql: &str, expected: &str) {
    let error = match engine.execute(request(sql)) {
        Ok(_) => panic!("{sql} must fail"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains(expected), "{sql}: {error}");
    assert!(!error.contains('\0'), "{sql} leaks an internal name");
}

#[test]
fn ranking_handles_ties_partitions_and_null_order() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT id, ROW_NUMBER() OVER w, RANK() OVER w, DENSE_RANK() OVER w FROM sales \
                 WINDOW w AS (PARTITION BY region ORDER BY amount DESC NULLS LAST) ORDER BY id",
                "1 3 3 2 | 2 1 1 1 | 3 2 1 1 | 4 4 4 3 | 5 2 2 2 | 6 1 1 1",
            ),
            // NULL sorts as larger than every value unless told otherwise.
            (
                "SELECT id, RANK() OVER (ORDER BY amount), RANK() OVER (ORDER BY amount DESC), \
                 RANK() OVER (ORDER BY amount NULLS FIRST) \
                 FROM sales WHERE region = 'east' ORDER BY id",
                "1 1 4 2 | 2 2 2 3 | 3 2 2 3 | 4 4 1 1",
            ),
            // Without ORDER BY every row is a peer of every other.
            (
                "SELECT id, RANK() OVER (PARTITION BY region) FROM sales WHERE id > 4 ORDER BY id",
                "5 1 | 6 1",
            ),
            // Both clauses take expressions.
            (
                "SELECT id, ROW_NUMBER() OVER (PARTITION BY id % 2 ORDER BY 0 - id) \
                 FROM sales ORDER BY id",
                "1 3 | 2 3 | 3 2 | 4 2 | 5 1 | 6 1",
            ),
        ],
    );
}

#[test]
fn relative_ranks_and_buckets_follow_postgresql() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT id, NTILE(4) OVER (ORDER BY id), NTILE(10) OVER (ORDER BY id) FROM sales ORDER BY id",
                "1 1 1 | 2 1 2 | 3 2 3 | 4 2 4 | 5 3 5 | 6 4 6",
            ),
            (
                "SELECT id, PERCENT_RANK() OVER (ORDER BY day), CUME_DIST() OVER (ORDER BY day) \
                 FROM sales WHERE region = 'east' ORDER BY id",
                "1 0 0.25 | 2 0.3333333333333333 0.75 | 3 0.3333333333333333 0.75 | 4 1 1",
            ),
            (
                "SELECT id, PERCENT_RANK() OVER (ORDER BY day), CUME_DIST() OVER (ORDER BY day) \
                 FROM sales WHERE id = 1",
                "1 0 1",
            ),
        ],
    );
}

#[test]
fn aggregates_outside_the_select_list_filter_and_order_groups() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT region FROM sales GROUP BY region HAVING SUM(amount) > 40",
                "east",
            ),
            (
                "SELECT region FROM sales GROUP BY region HAVING SUM(amount) / COUNT(amount) > 16 \
                 AND NOT COUNT(*) > 3",
                "west",
            ),
            (
                "SELECT region FROM sales GROUP BY region ORDER BY SUM(amount) LIMIT 1",
                "west",
            ),
            (
                "SELECT region, COUNT(*) AS n FROM sales GROUP BY region \
                 HAVING COUNT(*) > 1 AND MAX(amount) > 1 ORDER BY MIN(amount) DESC, region",
                "east 4 | west 2",
            ),
            (
                "SELECT region, RANK() OVER (ORDER BY region) FROM sales GROUP BY region \
                 HAVING SUM(amount) > 40",
                "east 1",
            ),
            (
                "SELECT id FROM sales WHERE region IN \
                 (SELECT region FROM sales GROUP BY region HAVING SUM(amount) < 40) ORDER BY id",
                "5 | 6",
            ),
        ],
    );
    let (columns, _) = result(
        &engine,
        "SELECT region FROM sales GROUP BY region HAVING SUM(amount) > 40 ORDER BY MAX(day)",
    );
    assert_eq!(columns, ["region"]);
}

#[test]
fn default_frame_ends_with_the_last_peer() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT id, SUM(amount) OVER w, COUNT(amount) OVER w, COUNT(*) OVER w, \
                 MIN(amount) OVER w, MAX(amount) OVER w, FIRST_VALUE(id) OVER w, \
                 LAST_VALUE(id) OVER w \
                 FROM sales WHERE region = 'east' WINDOW w AS (ORDER BY day) ORDER BY id",
                "1 10 1 1 10 10 1 1 | 2 50 3 3 10 20 1 3 | 3 50 3 3 10 20 1 3 | 4 50 3 4 10 20 1 4",
            ),
            (
                "SELECT id, SUM(amount) OVER (PARTITION BY region), COUNT(*) OVER () \
                 FROM sales ORDER BY id",
                "1 50 6 | 2 50 6 | 3 50 6 | 4 50 6 | 5 35 6 | 6 35 6",
            ),
        ],
    );
}

#[test]
fn rows_frames_move_with_the_row() {
    let (_directory, engine) = sales();
    let east = |function: &str, frame: &str| {
        rows(
            &engine,
            &format!(
                "SELECT {function} OVER (ORDER BY day, id ROWS {frame}) FROM sales \
                 WHERE region = 'east' ORDER BY id"
            ),
        )
    };
    for (function, frame, expected) in [
        ("SUM(amount)", "1 PRECEDING", "10 | 30 | 40 | 20"),
        ("SUM(amount)", "UNBOUNDED PRECEDING", "10 | 30 | 50 | 50"),
        (
            "SUM(amount)",
            "BETWEEN 1 PRECEDING AND 1 FOLLOWING",
            "30 | 50 | 40 | 20",
        ),
        (
            "SUM(amount)",
            "BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING",
            "50 | 40 | 20 | -",
        ),
        (
            "SUM(amount)",
            "BETWEEN 2 FOLLOWING AND 3 FOLLOWING",
            "20 | - | - | -",
        ),
        (
            "COUNT(amount)",
            "BETWEEN 2 FOLLOWING AND 3 FOLLOWING",
            "1 | 0 | 0 | 0",
        ),
        (
            "COUNT(*)",
            "BETWEEN 2 PRECEDING AND 1 PRECEDING",
            "0 | 1 | 2 | 2",
        ),
        (
            "AVG(amount)",
            "BETWEEN 1 PRECEDING AND CURRENT ROW",
            "10 | 15 | 20 | 20",
        ),
        (
            "FIRST_VALUE(id)",
            "BETWEEN 1 FOLLOWING AND 2 FOLLOWING",
            "2 | 3 | 4 | -",
        ),
        (
            "LAST_VALUE(id)",
            "BETWEEN CURRENT ROW AND 1 FOLLOWING",
            "2 | 3 | 4 | 4",
        ),
    ] {
        assert_eq!(east(function, frame), expected, "{function} {frame}");
    }
}

#[test]
fn moving_aggregates_equal_a_plain_recount() {
    let (_directory, engine) = open();
    let values = (0..40_i64)
        .map(|index| (index % 7 != 3).then_some((index * 7919) % 101 - 50))
        .collect::<Vec<_>>();
    let literals = values
        .iter()
        .enumerate()
        .map(|(index, value)| match value {
            Some(value) => format!("({index}, {value})"),
            None => format!("({index}, NULL)"),
        })
        .collect::<Vec<_>>()
        .join(", ");
    for sql in [
        "CREATE TABLE points (id BIGINT PRIMARY KEY, v BIGINT)".to_string(),
        format!("INSERT INTO points VALUES {literals}"),
    ] {
        engine.execute(request(&sql)).unwrap();
    }
    // Bounds as offsets from the row; both signs, so empty frames occur too.
    for start in -5_i64..=3 {
        for end in start..=4 {
            let bound = |offset: i64| match offset {
                0 => "CURRENT ROW".to_string(),
                offset if offset < 0 => format!("{} PRECEDING", -offset),
                offset => format!("{offset} FOLLOWING"),
            };
            let sql = format!(
                "SELECT SUM(v) OVER w, MIN(v) OVER w, MAX(v) OVER w, COUNT(v) OVER w FROM points \
                 WINDOW w AS (ORDER BY id ROWS BETWEEN {} AND {}) ORDER BY id",
                bound(start),
                bound(end)
            );
            let expected = (0..values.len() as i64)
                .map(|index| {
                    let frame = (index + start..=index + end)
                        .filter_map(|at| *values.get(usize::try_from(at).ok()?)?)
                        .collect::<Vec<_>>();
                    let value = |value: Option<i64>| {
                        value.map_or(RelationalValue::Null, RelationalValue::Integer)
                    };
                    vec![
                        value((!frame.is_empty()).then(|| frame.iter().sum())),
                        value(frame.iter().min().copied()),
                        value(frame.iter().max().copied()),
                        value(Some(frame.len() as i64)),
                    ]
                })
                .collect::<Vec<_>>();
            assert_eq!(result(&engine, &sql).1, expected, "{sql}");
        }
    }
}

#[test]
fn moving_float_sums_do_not_drift() {
    let (_directory, engine) = open();
    for sql in [
        "CREATE TABLE f (id BIGINT PRIMARY KEY, v DOUBLE PRECISION)",
        "INSERT INTO f VALUES (1, 10000000000000000.0), (2, 1.0), (3, 1.0), (4, 1.0)",
    ] {
        engine.execute(request(sql)).unwrap();
    }
    // Subtracting the first value from a running total would lose the ones.
    assert_eq!(
        result(
            &engine,
            "SELECT SUM(v) OVER (ORDER BY id ROWS 1 PRECEDING) FROM f ORDER BY id"
        )
        .1[2..],
        [
            vec![RelationalValue::Float(2.0)],
            vec![RelationalValue::Float(2.0)]
        ]
    );
}

#[test]
fn lag_and_lead_take_offsets_and_defaults() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT id, LAG(amount) OVER w, LAG(amount, 1, 0) OVER w, LEAD(id, 2, -1) OVER w, \
                 LAG(id, 1, day * 100) OVER w, LAG(id, 0) OVER w, LAG(id, NULL) OVER w \
                 FROM sales WHERE region = 'east' WINDOW w AS (ORDER BY id) ORDER BY id",
                "1 - 0 3 100 1 - | 2 10 10 4 1 2 - | 3 20 20 -1 2 3 - | 4 20 20 -1 3 4 -",
            ),
            // The neighbour stays inside the partition.
            (
                "SELECT id, LAG(id) OVER (PARTITION BY region ORDER BY id) \
                 FROM sales WHERE id > 3 ORDER BY id",
                "4 - | 5 - | 6 5",
            ),
        ],
    );
}

#[test]
fn windows_run_over_grouped_rows_and_inside_expressions() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT region, SUM(amount), RANK() OVER (ORDER BY SUM(amount) DESC), \
                 SUM(amount) * 100 / SUM(SUM(amount)) OVER () \
                 FROM sales GROUP BY region ORDER BY region",
                "east 50 1 58 | west 35 2 41",
            ),
            (
                "SELECT day, SUM(SUM(amount)) OVER (ORDER BY day) \
                 FROM sales GROUP BY day ORDER BY day",
                "1 15 | 2 85 | 3 85",
            ),
            (
                "SELECT region, AVG(MAX(amount)) OVER (ROWS BETWEEN 14 PRECEDING AND CURRENT ROW) \
                 FROM sales GROUP BY region ORDER BY region",
                "east 20 | west 25",
            ),
            (
                "SELECT region, day, LAG(SUM(amount), 2) OVER (PARTITION BY region ORDER BY day) \
                 FROM sales GROUP BY region, day ORDER BY region, day",
                "east 1 - | east 2 - | east 3 10 | west 1 - | west 2 -",
            ),
            // HAVING filters groups before the windows see them.
            (
                "SELECT region, SUM(amount), COUNT(*) OVER () \
                 FROM sales GROUP BY region HAVING SUM(amount) > 40",
                "east 50 1",
            ),
            (
                "SELECT UPPER(region) AS r, COUNT(*) AS n, ROW_NUMBER() OVER (ORDER BY COUNT(*)) \
                 FROM sales GROUP BY 1 ORDER BY 1",
                "EAST 4 2 | WEST 2 1",
            ),
            (
                "SELECT UPPER(region) AS r, COUNT(*) OVER () FROM sales GROUP BY r ORDER BY r",
                "EAST 2 | WEST 2",
            ),
            (
                "SELECT id, CASE WHEN ROW_NUMBER() OVER (ORDER BY id) = 1 THEN 'first' \
                 ELSE region END FROM sales WHERE id IN (1, 5) ORDER BY id",
                "1 first | 5 west",
            ),
            (
                "SELECT id, amount - AVG(amount) OVER (PARTITION BY region) \
                 FROM sales WHERE region = 'west' ORDER BY id",
                "5 -12.5 | 6 12.5",
            ),
        ],
    );
}

#[test]
fn distinct_order_and_limit_apply_after_windows() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT DISTINCT region, COUNT(*) OVER (PARTITION BY region) AS n \
                 FROM sales ORDER BY n DESC LIMIT 1",
                "east 4",
            ),
            (
                "SELECT id FROM sales WHERE region = 'east' \
                 ORDER BY ROW_NUMBER() OVER (ORDER BY id DESC) LIMIT 2 OFFSET 1",
                "3 | 2",
            ),
            (
                "SELECT id, COUNT(*) OVER () FROM sales ORDER BY id LIMIT 1",
                "1 6",
            ),
            // No rows give no windows, but one empty group is a row.
            ("SELECT id, COUNT(*) OVER () FROM sales WHERE id > 99", ""),
            (
                "SELECT COUNT(*), SUM(COUNT(*)) OVER () FROM sales WHERE id > 99",
                "0 0",
            ),
        ],
    );
    assert_eq!(
        result(
            &engine,
            "SELECT s.*, RANK() OVER (), SUM(id) OVER () AS total FROM sales s"
        )
        .0,
        ["id", "region", "day", "amount", "rank", "total"]
    );
}

#[test]
fn derived_tables_filter_join_and_nest() {
    let (_directory, engine) = sales();
    let ranked = "SELECT id, region, ROW_NUMBER() OVER (PARTITION BY region \
                  ORDER BY amount DESC NULLS LAST) AS n FROM sales";
    let through_cte = format!(
        "WITH ranked AS ({ranked}) SELECT region, id FROM ranked WHERE n <= 1 ORDER BY region"
    );
    let through_derived_table =
        format!("SELECT r.region, r.id FROM ({ranked}) r WHERE r.n <= 1 ORDER BY r.region");
    check(
        &engine,
        &[
            (through_cte.as_str(), "east 2 | west 6"),
            (through_derived_table.as_str(), "east 2 | west 6"),
            (
                "SELECT d.k, v FROM (SELECT region, SUM(amount) FROM sales GROUP BY region) \
                 AS d (k, v) ORDER BY d.k",
                "east 50 | west 35",
            ),
            (
                "SELECT s.id, d.total FROM sales s JOIN (SELECT region, SUM(amount) AS total \
                 FROM sales GROUP BY region) d ON s.region = d.region WHERE s.day = 1 \
                 ORDER BY s.id",
                "1 50 | 5 35",
            ),
            (
                "SELECT a.id, b.day FROM (SELECT id FROM sales WHERE id < 3) a \
                 JOIN (SELECT id, day FROM sales) b ON a.id = b.id ORDER BY a.id",
                "1 1 | 2 2",
            ),
            (
                "SELECT MAX(c.n) FROM (SELECT b.region, COUNT(*) AS n FROM \
                 (SELECT region FROM (SELECT region, id FROM sales) a WHERE a.id > 1) b \
                 GROUP BY b.region) c",
                "3",
            ),
            (
                "WITH west AS (SELECT id FROM sales WHERE region = 'west') \
                 SELECT d.id FROM (SELECT id FROM west) d ORDER BY d.id",
                "5 | 6",
            ),
            (
                "SELECT id FROM sales WHERE id IN (SELECT d.id FROM (SELECT id FROM sales \
                 WHERE region = 'west') d) ORDER BY id",
                "5 | 6",
            ),
            (
                "SELECT d.id, SUM(d.id) OVER (ORDER BY d.id) FROM (SELECT id FROM sales) d \
                 WHERE d.id < 4 ORDER BY d.id",
                "1 1 | 2 3 | 3 6",
            ),
        ],
    );
    engine
        .execute(request(
            "EXPLAIN SELECT id FROM (SELECT id FROM sales) d WHERE d.id = 1",
        ))
        .unwrap();
}

#[test]
fn unsupported_and_misplaced_shapes_are_refused() {
    let (_directory, engine) = sales();
    for (sql, expected) in [
        (
            "SELECT id FROM sales WHERE ROW_NUMBER() OVER () = 1",
            "not allowed in WHERE",
        ),
        (
            "SELECT region FROM sales GROUP BY region HAVING RANK() OVER () = 1",
            "not allowed in HAVING",
        ),
        (
            "SELECT RANK() OVER () AS r FROM sales GROUP BY r",
            "not allowed in GROUP BY",
        ),
        (
            "SELECT SUM(RANK() OVER ()) OVER () FROM sales",
            "cannot be nested",
        ),
        (
            "SELECT SUM(id) OVER missing FROM sales",
            "window missing does not exist",
        ),
        (
            "SELECT SUM(id) OVER (ORDER BY id GROUPS 1 PRECEDING) FROM sales",
            "GROUPS",
        ),
        (
            "SELECT SUM(id) OVER (ORDER BY id RANGE 1 PRECEDING) FROM sales",
            "RANGE",
        ),
        (
            "SELECT SUM(id) OVER (ROWS BETWEEN CURRENT ROW AND 1 PRECEDING) FROM sales",
            "cannot end before it starts",
        ),
        ("SELECT COUNT(DISTINCT id) OVER () FROM sales", "DISTINCT"),
        ("SELECT NTILE(0) OVER () FROM sales", "ntile requires"),
        ("SELECT NTILE(id) OVER () FROM sales", "ntile requires"),
        ("SELECT NTH_VALUE(id, 2) OVER () FROM sales", "nth_value"),
        ("SELECT SUM(region) OVER () FROM sales", "SUM requires"),
        (
            "SELECT id, SUM(amount) OVER () FROM sales GROUP BY id",
            "must appear in GROUP BY",
        ),
        ("SELECT id FROM (SELECT id FROM sales)", "alias"),
        (
            "SELECT d.id FROM sales s JOIN LATERAL (SELECT id FROM sales) d ON s.id = d.id",
            "outside relational v1",
        ),
        (
            "SELECT 1 FROM (SELECT id, id FROM sales) AS d",
            "derived table d has duplicate output column names",
        ),
        (
            "SELECT a FROM (SELECT id FROM sales) AS d (a, b)",
            "derived table d declares 2 columns but query returns 1",
        ),
    ] {
        fails(&engine, sql, expected);
    }
}

fn identity(
    id: &str,
    tables: &[&str],
    actions: &[SecurityAction],
) -> (
    tempfile::TempDir,
    Arc<IdentityAuthority>,
    AuthenticatedIdentity,
) {
    let directory = tempfile::tempdir().unwrap();
    let key = IdentityAuthority::bootstrap(
        directory.path(),
        PrincipalRecord {
            id: id.into(),
            tenant: "acme".into(),
            enabled: true,
            attributes: SubjectAttributes {
                department: "relational-test".into(),
                clearance: Classification::Restricted,
            },
            grants: vec![ScopeGrant {
                tenants: BTreeSet::from(["acme".to_string()]),
                collections: tables.iter().map(|table| table.to_string()).collect(),
                actions: actions.iter().copied().collect(),
            }],
            installation_actions: BTreeSet::from([
                SecurityAction::IdentityManage,
                SecurityAction::Schema,
            ]),
            delegation: Vec::new(),
        },
    )
    .unwrap();
    let authority = IdentityAuthority::open(directory.path()).unwrap().unwrap();
    let identity = authority.authenticate(&key.secret).unwrap();
    (directory, authority, identity)
}

#[test]
fn tables_read_only_inside_derived_tables_and_windows_are_authorized() {
    let (_directory, engine) = open();
    let (_admin_directory, _admin_authority, admin) = identity(
        "admin",
        &["sales", "secrets"],
        &[SecurityAction::Read, SecurityAction::Create],
    );
    let context = AuditContext {
        principal_id: "admin".into(),
        tenant_id: Some("acme".into()),
        transport: "protected-test".into(),
        request_id: None,
    };
    for sql in [
        "CREATE TABLE sales (id BIGINT PRIMARY KEY)",
        "CREATE TABLE secrets (id BIGINT PRIMARY KEY)",
    ] {
        let request = request(sql);
        let _permit = engine.authorize_request(&admin, &request).unwrap();
        engine
            .execute_authorized_with_audit(request, &context)
            .unwrap();
    }
    let (_limited_directory, _limited_authority, limited) =
        identity("limited", &["sales"], &[SecurityAction::Read]);
    for sql in [
        "SELECT d.id FROM (SELECT id FROM sales) d",
        "SELECT id, SUM(id) OVER (PARTITION BY id ORDER BY id) FROM sales",
    ] {
        assert!(
            engine.authorize_request(&limited, &request(sql)).is_ok(),
            "{sql}"
        );
    }
    let hidden = "(SELECT id FROM secrets)";
    for sql in [
        format!("SELECT d.id FROM {hidden} d"),
        format!("SELECT b.id FROM (SELECT a.id FROM {hidden} a) b"),
        format!("SELECT s.id FROM sales s JOIN {hidden} d ON s.id = d.id"),
        format!("SELECT s.id FROM sales s JOIN sales t ON s.id = {hidden}"),
        format!("SELECT DISTINCT ON ({hidden}) id FROM sales"),
        format!("SELECT RANK() OVER (PARTITION BY {hidden}) FROM sales"),
        format!("SELECT RANK() OVER (ORDER BY {hidden}) FROM sales"),
        format!("SELECT SUM(id) OVER (ROWS {hidden} PRECEDING) FROM sales"),
        format!("SELECT SUM({hidden}) OVER () FROM sales"),
        format!("SELECT LAG(id, 1, {hidden}) OVER () FROM sales"),
        format!("SELECT RANK() OVER w FROM sales WINDOW w AS (ORDER BY {hidden})"),
        format!("SELECT id FROM sales ORDER BY RANK() OVER (ORDER BY {hidden})"),
        format!("SELECT CASE WHEN id = 1 THEN {hidden} END FROM sales"),
    ] {
        let tables = RelationalEngine::analyze_statement(&sql).unwrap().tables;
        assert!(tables.contains(&"secrets".to_string()), "{sql}: {tables:?}");
        assert!(
            matches!(
                engine.authorize_request(&limited, &request(&sql)),
                Err(GaussError::Security(SecurityError::Forbidden))
            ),
            "{sql}"
        );
    }
}

#[test]
fn filter_limits_the_rows_an_aggregate_reads() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT region, COUNT(*) FILTER (WHERE amount > 10) AS n, \
                 SUM(amount) FILTER (WHERE day = 1) AS s FROM sales GROUP BY region ORDER BY region",
                "east 2 10 | west 1 5",
            ),
            // No row passes: COUNT is 0 and the others are NULL.
            (
                "SELECT COUNT(*) FILTER (WHERE day > 9), COUNT(amount) FILTER (WHERE day > 9), \
                 MAX(amount) FILTER (WHERE day > 9) FROM sales",
                "0 0 -",
            ),
            (
                "SELECT COUNT(DISTINCT amount) FILTER (WHERE region = 'east') FROM sales",
                "2",
            ),
            // In HAVING, ORDER BY, inside an expression and over a window.
            (
                "SELECT region FROM sales GROUP BY region \
                 HAVING COUNT(*) FILTER (WHERE day = 2) = 2",
                "east",
            ),
            (
                "SELECT region FROM sales GROUP BY region \
                 ORDER BY SUM(amount) FILTER (WHERE day = 2) DESC, region DESC",
                "east | west",
            ),
            (
                "SELECT SUM(amount) FILTER (WHERE region = 'east') - 1 FROM sales",
                "49",
            ),
            (
                "SELECT id, COUNT(*) FILTER (WHERE amount = 20) OVER (ORDER BY id) \
                 FROM sales WHERE region = 'east' ORDER BY id",
                "1 0 | 2 1 | 3 2 | 4 2",
            ),
        ],
    );
    fails(
        &engine,
        "SELECT LOWER(region) FILTER (WHERE id = 1) FROM sales",
        "FILTER",
    );
    fails(
        &engine,
        "SELECT RANK() FILTER (WHERE id = 1) OVER () FROM sales",
        "FILTER",
    );
}

#[test]
fn spread_aggregates_follow_postgresql() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            // The five non-NULL amounts have mean 17 and squared deviations 380.
            (
                "SELECT VAR_SAMP(amount), VARIANCE(amount), VAR_POP(amount), \
                 STDDEV_SAMP(amount), STDDEV(amount), STDDEV_POP(amount) FROM sales",
                "95 95 76 9.746794344808963 9.746794344808963 8.717797887081348",
            ),
            // One value has no sample spread; no value has no spread at all.
            (
                "SELECT STDDEV(amount), STDDEV_POP(amount) FROM sales WHERE id = 1",
                "- 0",
            ),
            (
                "SELECT STDDEV(amount), VAR_POP(amount) FROM sales WHERE id = 4",
                "- -",
            ),
            (
                "SELECT region, VARIANCE(amount * 2) FROM sales GROUP BY region \
                 HAVING STDDEV(amount) > 6 ORDER BY STDDEV(amount) DESC",
                "west 1250",
            ),
            (
                "SELECT VAR_POP(DISTINCT amount), \
                 VAR_SAMP(amount) FILTER (WHERE region = 'west') FROM sales",
                "92.1875 312.5",
            ),
            // The whole partition, then a frame that moves.
            (
                "SELECT id, VAR_POP(amount) OVER (PARTITION BY region) FROM sales \
                 WHERE region = 'west' ORDER BY id",
                "5 156.25 | 6 156.25",
            ),
            (
                "SELECT id, VAR_POP(amount) OVER (ORDER BY id ROWS 1 PRECEDING) FROM sales \
                 ORDER BY id",
                "1 0 | 2 25 | 3 0 | 4 0 | 5 0 | 6 156.25",
            ),
        ],
    );
    fails(&engine, "SELECT STDDEV(region) FROM sales", "numeric");
}

#[test]
fn a_large_offset_does_not_hide_the_spread() {
    let (_directory, engine) = open();
    engine
        .execute(request(
            "CREATE TABLE f (id BIGINT PRIMARY KEY, v NUMERIC(20, 2))",
        ))
        .unwrap();
    engine
        .execute(request(
            "INSERT INTO f VALUES (1, 1000000000004), (2, 1000000000007), \
             (3, 1000000000013), (4, 1000000000016)",
        ))
        .unwrap();
    // A sum of squares would lose every digit of this answer.
    check(&engine, &[("SELECT VARIANCE(v) FROM f", "30")]);
}

#[test]
fn percentile_cont_interpolates_as_postgresql_does() {
    let (_directory, engine) = sales();
    let half = "PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY amount)";
    check(
        &engine,
        &[
            // The amounts in order are 5, 10, 20, 20, 30.
            (
                "SELECT PERCENTILE_CONT(0) WITHIN GROUP (ORDER BY amount), \
                 PERCENTILE_CONT(0.25) WITHIN GROUP (ORDER BY amount), \
                 PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY amount), \
                 PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY amount DESC), \
                 percentile_cont(1) WITHIN GROUP (ORDER BY amount) FROM sales",
                "5 10 26 7 30",
            ),
            (
                &format!(
                    "SELECT region, {half} AS median FROM sales GROUP BY region ORDER BY median"
                ),
                "west 17.5 | east 20",
            ),
            (
                &format!("SELECT region FROM sales GROUP BY region HAVING {half} > 18"),
                "east",
            ),
            (
                "SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY amount * 2) \
                 FILTER (WHERE region = 'west') + 1 FROM sales",
                "36",
            ),
            // DISTINCT leaves the streaming path; the answer stays the same.
            (
                &format!("SELECT DISTINCT {half}, COUNT(DISTINCT amount) FROM sales"),
                "20 4",
            ),
            (&format!("SELECT {half} FROM sales WHERE id = 4"), "-"),
        ],
    );
    for (sql, expected) in [
        (
            "PERCENTILE_CONT(1.5) WITHIN GROUP (ORDER BY amount)",
            "between 0 and 1",
        ),
        (
            "PERCENTILE_CONT(day) WITHIN GROUP (ORDER BY amount)",
            "between 0 and 1",
        ),
        (
            "PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY region)",
            "numeric",
        ),
        (
            "PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY amount, day)",
            "WITHIN GROUP",
        ),
        ("PERCENTILE_CONT(0.5)", "WITHIN GROUP"),
        ("SUM(amount) WITHIN GROUP (ORDER BY amount)", "WITHIN GROUP"),
        (
            "PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY amount) OVER ()",
            "outside relational v1",
        ),
    ] {
        fails(&engine, &format!("SELECT {sql} FROM sales"), expected);
    }
}

#[test]
fn median_is_the_half_of_percentile_cont() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            ("SELECT MEDIAN(amount) FROM sales", "20"),
            (
                "SELECT region, median(amount) AS m FROM sales GROUP BY region ORDER BY m",
                "west 17.5 | east 20",
            ),
            (
                "SELECT MEDIAN(amount * 2) FILTER (WHERE region = 'west') + 1 FROM sales",
                "36",
            ),
            (
                "SELECT region FROM sales GROUP BY region HAVING MEDIAN(amount) > 18",
                "east",
            ),
            // DISTINCT leaves the streaming path; the answer stays the same.
            (
                "SELECT DISTINCT MEDIAN(amount), COUNT(DISTINCT amount) FROM sales",
                "20 4",
            ),
            ("SELECT MEDIAN(amount) FROM sales WHERE id = 4", "-"),
        ],
    );
    for (sql, expected) in [
        ("MEDIAN(region)", "numeric"),
        ("MEDIAN(DISTINCT amount)", "DISTINCT"),
        ("MEDIAN(amount, day)", "one column"),
        ("MEDIAN(amount) WITHIN GROUP (ORDER BY day)", "WITHIN GROUP"),
        ("MEDIAN(amount) OVER ()", "outside relational v1"),
    ] {
        fails(&engine, &format!("SELECT {sql} FROM sales"), expected);
    }
}

#[test]
fn percentile_disc_returns_a_value_of_the_column() {
    let (_directory, engine) = sales();
    for sql in [
        "CREATE TABLE unordered (id BIGINT PRIMARY KEY, j JSONB, v VECTOR(2))",
        "CREATE TABLE t (id BIGINT PRIMARY KEY, day DATE, price NUMERIC(10,2), at TIMESTAMPTZ)",
        "INSERT INTO t VALUES (1, '2026-03-01', 9.50, '2026-03-01T00:00:00Z'), \
         (2, '2026-01-01', 10.25, '2026-01-01T00:00:00Z'), (3, '2026-02-01', NULL, NULL)",
    ] {
        engine.execute(request(sql)).unwrap();
    }
    let disc = |fraction: &str, order: &str| {
        format!("PERCENTILE_DISC({fraction}) WITHIN GROUP (ORDER BY {order})")
    };
    check(
        &engine,
        &[
            // The amounts in order are 5, 10, 20, 20, 30: the first one at or after the fraction.
            (
                &format!(
                    "SELECT {}, {}, {}, {}, {}, {} FROM sales",
                    disc("0", "amount"),
                    disc("0.2", "amount"),
                    disc("0.21", "amount"),
                    disc("0.5", "amount"),
                    disc("1", "amount"),
                    disc("0.2", "amount DESC"),
                ),
                "5 5 10 20 30 30",
            ),
            (
                &format!(
                    "SELECT region, {} AS m FROM sales GROUP BY region ORDER BY m",
                    disc("0.5", "amount")
                ),
                "west 5 | east 20",
            ),
            // The regions in order are four times east, then two times west.
            (
                &format!(
                    "SELECT {}, {} FROM sales",
                    disc("0.6", "region"),
                    disc("0.7", "region")
                ),
                "east west",
            ),
            (
                &format!(
                    "SELECT {} FILTER (WHERE region = 'west') + 1 FROM sales",
                    disc("0.5", "amount * 2")
                ),
                "11",
            ),
            // DISTINCT leaves the streaming path; the answer stays the same.
            (
                &format!(
                    "SELECT DISTINCT {}, COUNT(DISTINCT amount) FROM sales",
                    disc("0.5", "region")
                ),
                "east 4",
            ),
            (
                &format!("SELECT {} FROM sales WHERE id = 4", disc("0.5", "amount")),
                "-",
            ),
        ],
    );
    let execution = engine
        .execute(request(&format!(
            "SELECT {}, {}, {} FROM t",
            disc("0.5", "day"),
            disc("0.5", "price"),
            disc("1", "at")
        )))
        .unwrap();
    let SqlResult::Rows {
        column_types, rows, ..
    } = &execution.response.results[0]
    else {
        panic!("a query returns rows");
    };
    assert_eq!(
        column_types,
        &[
            RelationalType::Date,
            RelationalType::Decimal {
                precision: 10,
                scale: 2
            },
            RelationalType::TimestampUtc,
        ]
    );
    assert_eq!(rows[0][0], RelationalValue::Date("2026-02-01".into()));
    assert_eq!(rows[0][1], RelationalValue::Decimal("9.50".into()));
    assert!(
        matches!(&rows[0][2], RelationalValue::TimestampUtc(at) if at.starts_with("2026-03-01"))
    );
    for (sql, expected) in [
        (disc("1.5", "amount"), "between 0 and 1"),
        (disc("day", "amount"), "between 0 and 1"),
        (disc("0.5", "amount, day"), "WITHIN GROUP"),
        ("PERCENTILE_DISC(0.5)".into(), "WITHIN GROUP"),
        (
            format!("{} OVER ()", disc("0.5", "amount")),
            "outside relational v1",
        ),
    ] {
        fails(&engine, &format!("SELECT {sql} FROM sales"), expected);
    }
    for column in ["j", "v"] {
        let sql = format!("SELECT {} FROM unordered", disc("0.5", column));
        fails(&engine, &sql, "a column that has an order");
    }
}

#[test]
fn union_all_appends_the_rows_of_each_query() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            // Duplicates stay, in the order of the queries.
            (
                "SELECT id, region FROM sales WHERE id = 1 UNION ALL \
                 SELECT id, region FROM sales WHERE id = 5 UNION ALL \
                 SELECT id, region FROM sales WHERE id = 1",
                "1 east | 5 west | 1 east",
            ),
            // ORDER BY and LIMIT belong to the whole; names come from the first query.
            (
                "SELECT id AS n FROM sales WHERE region = 'west' UNION ALL \
                 SELECT day FROM sales WHERE region = 'east' ORDER BY n DESC LIMIT 3 OFFSET 1",
                "5 | 3 | 2",
            ),
            (
                "SELECT region, 'low' AS side, MIN(amount) AS amount FROM sales GROUP BY region \
                 UNION ALL \
                 SELECT region, 'high', MAX(amount) FROM sales GROUP BY region ORDER BY 1, 3",
                "east low 10 | east high 20 | west low 5 | west high 30",
            ),
            // In parentheses a query keeps its own ORDER BY and LIMIT.
            (
                "(SELECT id FROM sales ORDER BY id DESC LIMIT 1) UNION ALL \
                 (SELECT id FROM sales ORDER BY id LIMIT 1)",
                "6 | 1",
            ),
            (
                "WITH e AS (SELECT amount FROM sales WHERE region = 'east'), \
                 a AS (SELECT amount FROM e UNION ALL SELECT amount FROM sales WHERE id = 6) \
                 SELECT COUNT(*), SUM(amount) FROM a",
                "5 80",
            ),
            (
                "SELECT SUM(d.v) FROM (SELECT id AS v FROM sales UNION ALL \
                 SELECT day FROM sales) d",
                "32",
            ),
            (
                "SELECT id FROM sales WHERE id IN (SELECT id FROM sales WHERE id = 2 UNION ALL \
                 SELECT id FROM sales WHERE id = 4) ORDER BY id",
                "2 | 4",
            ),
            // BIGINT beside DOUBLE PRECISION becomes DOUBLE PRECISION.
            (
                "SELECT id AS v FROM sales WHERE id = 1 UNION ALL \
                 SELECT STDDEV_POP(amount) * 0 + 0.5 FROM sales ORDER BY v",
                "0.5 | 1",
            ),
        ],
    );
    for (sql, expected) in [
        (
            "SELECT id FROM sales UNION ALL SELECT id, day FROM sales",
            "same number of columns",
        ),
        (
            "SELECT id FROM sales UNION ALL SELECT region FROM sales",
            "cannot be matched",
        ),
        (
            "SELECT id FROM sales INTERSECT SELECT id FROM sales",
            "outside relational v1",
        ),
        (
            "SELECT id FROM sales EXCEPT ALL SELECT id FROM sales",
            "outside relational v1",
        ),
        (
            "SELECT id FROM sales UNION ALL SELECT id FROM sales ORDER BY day",
            "day",
        ),
    ] {
        fails(&engine, sql, expected);
    }
}

#[test]
fn union_keeps_each_row_once() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            // Rows repeat inside a query as well as between two; NULL equals NULL.
            (
                "SELECT region, amount FROM sales UNION \
                 SELECT region, amount FROM sales WHERE region = 'east' ORDER BY 1, 2",
                "east 10 | east 20 | east - | west 5 | west 30",
            ),
            (
                "SELECT NULL AS n FROM sales UNION SELECT amount FROM sales WHERE id IN (1, 4) ORDER BY n",
                "10 | -",
            ),
            (
                "SELECT day FROM sales UNION DISTINCT SELECT day FROM sales ORDER BY day",
                "1 | 2 | 3",
            ),
            // From left to right: UNION covers everything before it, UNION ALL adds to it.
            (
                "SELECT 1 AS n FROM sales WHERE id = 1 UNION ALL SELECT 1 FROM sales WHERE id = 1 UNION SELECT 1 FROM sales WHERE id = 1",
                "1",
            ),
            (
                "SELECT 1 AS n FROM sales WHERE id = 1 UNION SELECT 1 FROM sales WHERE id = 1 UNION ALL SELECT 1 FROM sales WHERE id = 1",
                "1 | 1",
            ),
            (
                "SELECT 1 AS n FROM sales WHERE id = 1 UNION ALL (SELECT 1 FROM sales WHERE id = 1 UNION SELECT 1 FROM sales WHERE id = 1)",
                "1 | 1",
            ),
            (
                "SELECT 1 AS n FROM sales WHERE id = 1 UNION (SELECT 1 FROM sales WHERE id = 1 UNION ALL SELECT 1 FROM sales WHERE id = 1)",
                "1",
            ),
            // Values are equal in the type of the result.
            (
                "SELECT id AS v FROM sales WHERE id = 1 UNION \
                 SELECT STDDEV_POP(amount) * 0 + 1 FROM sales",
                "1",
            ),
            // The third query widens the column after the first two were compared.
            (
                "SELECT 9007199254740992 AS v FROM sales UNION SELECT 9007199254740993 FROM sales UNION ALL \
                 SELECT STDDEV_POP(amount) * 0 FROM sales ORDER BY v",
                "0 | 9007199254740992 | 9007199254740992",
            ),
            // Here the third query makes two rows equal that were kept before.
            (
                "SELECT 9007199254740992 AS v FROM sales UNION \
                 SELECT 9007199254740993 FROM sales UNION \
                 SELECT STDDEV_POP(amount) * 0 FROM sales ORDER BY v",
                "0 | 9007199254740992",
            ),
            (
                "SELECT COUNT(*) FROM (SELECT region FROM sales UNION SELECT region FROM sales) d",
                "2",
            ),
            (
                "SELECT id FROM sales WHERE day IN (SELECT 1 FROM sales UNION SELECT 3 FROM sales) ORDER BY id",
                "1 | 4 | 5",
            ),
        ],
    );
    fails(
        &engine,
        "SELECT id FROM sales UNION SELECT region FROM sales",
        "cannot be matched",
    );
}

#[test]
fn two_spellings_of_a_date_are_one_value() {
    let (_directory, engine) = open();
    for sql in [
        "CREATE TABLE d (id BIGINT PRIMARY KEY, day DATE)",
        "INSERT INTO d VALUES (1, '2026-1-1'), (2, '2026-01-01'), (3, '2026-01-11')",
    ] {
        engine.execute(request(sql)).unwrap();
    }
    check(
        &engine,
        &[
            (
                "SELECT COUNT(*) FROM (SELECT day FROM d WHERE id = 1 UNION SELECT day FROM d) u",
                "2",
            ),
            ("SELECT COUNT(DISTINCT day) FROM d", "2"),
            (
                "SELECT COUNT(*) FROM (SELECT day FROM d GROUP BY day) g",
                "2",
            ),
            (
                "SELECT COUNT(*) FROM d a JOIN d b ON a.day = b.day AND a.id < b.id",
                "1",
            ),
        ],
    );
}

#[test]
fn the_row_limit_of_a_union_counts_the_rows_that_stay() {
    let (_directory, engine) = pairs();
    let part = |shift: u32| {
        format!(
            "SELECT a.id * 1000 + b.id + {shift} AS v FROM n a JOIN n b ON a.id <> b.id \
             WHERE a.id <= 170 GROUP BY a.id, b.id"
        )
    };
    check(
        &engine,
        &[(
            &format!("SELECT COUNT(*) FROM ({} UNION {}) d", part(0), part(0)),
            "59330",
        )],
    );
    for union in [
        format!("{} UNION ALL {}", part(0), part(0)),
        format!("{} UNION {}", part(0), part(1_000_000)),
    ] {
        fails(&engine, &union, "more than 100000 rows");
    }
}

#[test]
fn public_is_the_schema_of_every_table() {
    let (_directory, engine) = sales();
    for sql in [
        "CREATE TABLE public.teams (region TEXT PRIMARY KEY, lead TEXT)",
        "INSERT INTO public.teams VALUES ('east', 'Ana')",
        "INSERT INTO teams VALUES ('west', 'Bo')",
        "UPDATE Public.\"teams\" SET lead = 'Cy' WHERE region = 'west'",
        // Up to 0.10.0 `public.old` made a table with this name; quoted, it stays in reach.
        "CREATE TABLE \"public.old\" (id BIGINT PRIMARY KEY)",
        "INSERT INTO \"public.old\" VALUES (7)",
    ] {
        engine
            .execute(request(sql))
            .unwrap_or_else(|error| panic!("{sql}: {error}"));
    }
    check(
        &engine,
        &[
            (
                "SELECT t.lead, SUM(s.amount) FROM public.sales s \
                 JOIN public.teams t ON t.region = s.region GROUP BY t.lead ORDER BY 1",
                "Ana 50 | Cy 35",
            ),
            (
                "SELECT teams.lead FROM public.teams WHERE teams.region = 'east'",
                "Ana",
            ),
            ("SELECT id FROM \"public.old\"", "7"),
        ],
    );
    fails(&engine, "SELECT id FROM other.sales", "other.sales");
}

#[test]
fn a_quoted_alias_keeps_its_case_in_the_result() {
    let (_directory, engine) = sales();
    for (sql, expected) in [
        (
            "SELECT id AS \"Order Id\", day AS Day FROM sales",
            ["Order Id", "day"],
        ),
        (
            "SELECT region AS \"Region\", SUM(amount) AS \"Total\" FROM sales \
             GROUP BY region ORDER BY \"Total\"",
            ["Region", "Total"],
        ),
        (
            "SELECT id AS \"Id\", RANK() OVER (ORDER BY id) AS \"Rank\" FROM sales",
            ["Id", "Rank"],
        ),
        (
            "SELECT d.\"Id\" AS \"Outer\", d.\"Id\" AS plain \
             FROM (SELECT id AS \"Id\" FROM sales) d",
            ["Outer", "plain"],
        ),
        (
            "SELECT id AS \"First\", day AS \"D\" FROM sales UNION ALL \
             SELECT day, id FROM sales ORDER BY \"First\"",
            ["First", "D"],
        ),
    ] {
        assert_eq!(result(&engine, sql).0, expected, "{sql}");
    }
}

/// 350 rows joined with each other: 122,150 pairs, each a group of its own.
fn pairs() -> (tempfile::TempDir, Arc<RelationalEngine>) {
    let (directory, engine) = open();
    let rows = (1..=350)
        .map(|id| format!("({id}, 'a note no group needs to keep')"))
        .collect::<Vec<_>>()
        .join(",");
    for sql in [
        "CREATE TABLE n (id BIGINT PRIMARY KEY, note TEXT)".to_string(),
        format!("INSERT INTO n VALUES {rows}"),
    ] {
        engine.execute(request(&sql)).unwrap();
    }
    (directory, engine)
}

#[test]
fn a_group_by_keeps_more_than_100000_groups() {
    let (_directory, engine) = pairs();
    let grouped = "SELECT a.id AS x, b.id AS y, SUM(a.id * b.id) AS total FROM n a \
                   JOIN n b ON a.id <> b.id GROUP BY a.id, b.id";
    check(
        &engine,
        &[(
            &format!("{grouped} ORDER BY total DESC, x LIMIT 2"),
            "349 350 122150 | 350 349 122150",
        )],
    );
    fails(&engine, grouped, "more than 100000");
}

#[test]
fn a_window_reads_more_than_100000_groups() {
    let (_directory, engine) = pairs();
    let ranked = "SELECT a.id AS x, b.id AS y, \
                  ROW_NUMBER() OVER (ORDER BY SUM(a.id * b.id), a.id) AS place, \
                  COUNT(*) OVER () AS groups FROM n a JOIN n b ON a.id <> b.id \
                  GROUP BY a.id, b.id";
    check(
        &engine,
        &[(
            &format!("{ranked} ORDER BY place DESC LIMIT 2"),
            "350 349 122150 122150 | 349 350 122149 122150",
        )],
    );
    // The answer has a limit of its own, and never loses rows in silence.
    fails(&engine, ranked, "more than 100000");
}

#[test]
fn grouped_columns_can_be_quoted_everywhere() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[
            (
                "SELECT \"region\" AS r, COUNT(*) FROM sales GROUP BY \"region\" \
                 ORDER BY \"region\" DESC",
                "west 2 | east 4",
            ),
            (
                "SELECT \"region\" AS r, COUNT(*) FROM sales GROUP BY \"region\" \
                 HAVING \"region\" = 'east'",
                "east 4",
            ),
        ],
    );
}

#[test]
fn a_literal_in_a_union_takes_the_type_of_the_other_queries() {
    let (_directory, engine) = sales();
    for sql in [
        "CREATE TABLE ledger (id BIGINT PRIMARY KEY, amount NUMERIC(20, 2))",
        "INSERT INTO ledger VALUES (1, 12345678901234567.89)",
    ] {
        engine.execute(request(sql)).unwrap();
    }
    check(
        &engine,
        &[
            (
                "SELECT id, NULL AS amount FROM ledger UNION ALL \
                 SELECT id, amount FROM sales WHERE id = 1",
                "1 - | 1 10",
            ),
            (
                "SELECT amount FROM sales WHERE id = 1 UNION ALL SELECT NULL FROM ledger",
                "10 | -",
            ),
            (
                "SELECT NULL AS x FROM ledger UNION ALL SELECT NULL FROM ledger",
                "- | -",
            ),
            (
                "SELECT 0.00 AS amount FROM ledger UNION ALL SELECT amount FROM ledger",
                "Decimal(\"0\") | Decimal(\"12345678901234567.89\")",
            ),
            (
                "SELECT amount FROM ledger UNION ALL SELECT -1.5 FROM ledger",
                "Decimal(\"12345678901234567.89\") | Decimal(\"-1.5\")",
            ),
            (
                "SELECT 0.5 AS x FROM ledger UNION ALL SELECT CAST(2 AS DOUBLE PRECISION) FROM ledger",
                "0.5 | 2",
            ),
        ],
    );
}

#[test]
fn a_schema_name_never_means_a_cte() {
    let (_directory, engine) = sales();
    check(
        &engine,
        &[(
            "WITH sales AS (SELECT * FROM public.sales WHERE id = 1) SELECT COUNT(*) FROM sales",
            "1",
        )],
    );
    // PostgreSQL reads the table here; a wrong answer would be worse than none.
    fails(
        &engine,
        "WITH sales AS (SELECT * FROM public.sales WHERE id = 1) \
         SELECT COUNT(*) FROM public.sales",
        "rename the CTE",
    );
}

#[test]
fn a_union_of_more_than_100000_rows_is_refused() {
    let (_directory, engine) = pairs();
    fails(
        &engine,
        "SELECT a.id AS x FROM n a JOIN n b ON a.id <> b.id GROUP BY a.id, b.id \
         UNION ALL SELECT id FROM n LIMIT 1",
        "UNION has more than 100000",
    );
}

#[test]
fn the_values_of_a_percentile_count_as_memory() {
    let (_directory, engine) = pairs();
    // 122,150 texts of 500 bytes for one answer.
    fails(
        &engine,
        &format!(
            "SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY a.note || '{}') \
             FROM n a JOIN n b ON a.id <> b.id",
            "x".repeat(500)
        ),
        "memory",
    );
}

#[test]
fn the_parts_of_an_aggregate_expression_count_as_memory() {
    let (_directory, engine) = pairs();
    // 40 sums a group: over 300 MB if they were kept.
    let sums = (0..40)
        .map(|n| format!("SUM(a.id + {n})"))
        .collect::<Vec<_>>()
        // In brackets, because an expression has at most 32 levels.
        .chunks(8)
        .map(|part| format!("({})", part.join(" + ")))
        .collect::<Vec<_>>()
        .join(" + ");
    fails(
        &engine,
        &format!(
            "SELECT a.id, {sums} AS s FROM n a JOIN n b ON a.id <> b.id \
             GROUP BY a.id, b.id ORDER BY s LIMIT 1"
        ),
        "memory",
    );
}
