//! NUMERIC through SQL: exact totals, averages and arithmetic, with the
//! values PostgreSQL gives.
use super::*;

fn engine() -> (tempfile::TempDir, Arc<RelationalEngine>) {
    let directory = tempfile::tempdir().unwrap();
    let engine = RelationalEngine::open(
        directory.path(),
        TransactionJournal::open(directory.path()).unwrap(),
    )
    .unwrap();
    (directory, engine)
}

fn execute(engine: &RelationalEngine, sql: &str) -> Result<SqlResult> {
    engine
        .execute(SqlExecutionRequest {
            statements: vec![crate::SqlStatementRequest {
                sql: sql.into(),
                parameters: Vec::new(),
            }],
            idempotency_key: None,
            retry_id: None,
        })
        .map(|execution| execution.response.results[0].clone())
}

/// Every value of the result as text, so scales are compared too.
fn rows(engine: &RelationalEngine, sql: &str) -> Vec<Vec<String>> {
    let result = execute(engine, sql).unwrap_or_else(|error| panic!("{sql}: {error}"));
    let SqlResult::Rows { rows, .. } = result else {
        panic!("{sql} must return rows");
    };
    rows.into_iter()
        .map(|row| {
            row.into_iter()
                .map(|value| match value {
                    RelationalValue::Null => "NULL".into(),
                    RelationalValue::Integer(value) => value.to_string(),
                    RelationalValue::Float(value) => format!("float {value}"),
                    RelationalValue::Decimal(value) => value,
                    RelationalValue::Text(value) => value,
                    RelationalValue::Boolean(value) => value.to_string(),
                    other => format!("{other:?}"),
                })
                .collect()
        })
        .collect()
}

#[test]
fn sum_and_avg_over_numeric_are_exact_and_agree_on_both_paths() {
    let (_directory, engine) = engine();
    for sql in [
        "CREATE TABLE sale (id INTEGER PRIMARY KEY, shop TEXT, price NUMERIC(12,2), qty INTEGER, weight DOUBLE PRECISION)",
        "INSERT INTO sale VALUES (1, 'a', 0.10, 1, 0.5), (2, 'a', 0.20, 2, 0.5), (3, 'b', -5.25, 3, 1.5), (4, 'b', NULL, 4, NULL), (5, 'c', NULL, 5, 2)",
    ] {
        execute(&engine, sql).unwrap();
    }
    let by_shop = vec![
        vec!["a".to_string(), "0.30".into(), "0.1500000000000000".into()],
        vec!["b".into(), "-5.25".into(), "-5.2500000000000000".into()],
        vec!["c".into(), "NULL".into(), "NULL".into()],
    ];
    assert_eq!(
        rows(
            &engine,
            "SELECT shop, SUM(price), AVG(price) FROM sale GROUP BY shop ORDER BY shop"
        ),
        by_shop
    );
    // A CTE takes the general path instead of the streaming one.
    assert_eq!(
        rows(
            &engine,
            "WITH s AS (SELECT shop, price FROM sale) SELECT shop, SUM(price), AVG(price) FROM s GROUP BY shop ORDER BY shop"
        ),
        by_shop
    );
    assert_eq!(
        rows(
            &engine,
            "SELECT SUM(price * qty), SUM(price) * 1.00, SUM(price * weight), SUM(DISTINCT price), COALESCE(SUM(price), 0) FROM sale"
        ),
        [["-15.25", "-4.9500", "float -7.725", "-4.95", "-4.95"]]
    );
    assert_eq!(
        rows(
            &engine,
            "SELECT shop, SUM(price) AS total FROM sale GROUP BY shop HAVING SUM(price) > 0.155"
        ),
        [["a", "0.30"]]
    );
}

#[test]
fn numeric_arithmetic_promotes_like_postgresql() {
    let (_directory, engine) = engine();
    for sql in [
        "CREATE TABLE n (id INTEGER PRIMARY KEY, d NUMERIC(12,3), i INTEGER, f DOUBLE PRECISION)",
        "INSERT INTO n VALUES (1, 7.500, 2, 0.5)",
    ] {
        execute(&engine, sql).unwrap();
    }
    for (expression, expected) in [
        ("d + i", "9.500"),
        ("i - d", "-5.500"),
        ("d * d", "56.250000"),
        ("d / i", "3.7500000000000000"),
        ("d / 9", "0.8333333333333333"),
        ("d % i", "1.500"),
        ("-d", "-7.500"),
        ("ABS(-d)", "7.500"),
        ("d + 0.0005", "7.5005"),
        ("d * f", "float 3.75"),
        ("i * 1.5", "float 3"),
        ("NULLIF(d, 7.5)", "NULL"),
        ("GREATEST(d, i)", "7.500"),
        ("CASE WHEN d * 2 = 15 THEN d ELSE 0 END", "7.500"),
        ("d + i > 9.4999", "true"),
    ] {
        assert_eq!(
            rows(&engine, &format!("SELECT {expression} FROM n")),
            [[expected]],
            "{expression}"
        );
    }
    execute(&engine, "CREATE INDEX n_d ON n (d)").unwrap();
    for (predicate, count) in [
        ("d > 7.4999", "1"),
        ("d = 7.50000", "1"),
        ("d = 7.50001", "0"),
        ("d BETWEEN 7.49999 AND 8", "1"),
        ("d IN (7.50001, 7.5)", "1"),
    ] {
        assert_eq!(
            rows(
                &engine,
                &format!("SELECT COUNT(*) FROM n WHERE {predicate}")
            ),
            [[count]],
            "{predicate}"
        );
    }
    let error = execute(&engine, "SELECT d / 0 FROM n").unwrap_err();
    assert!(error.to_string().contains("division by zero"), "{error}");
}

#[test]
fn numeric_results_stop_at_38_digits_instead_of_wrapping() {
    let (_directory, engine) = engine();
    let nines = "9".repeat(38);
    for sql in [
        "CREATE TABLE big (id INTEGER PRIMARY KEY, d NUMERIC(38,0))".to_string(),
        format!("INSERT INTO big VALUES (1, {nines}), (2, 1)"),
    ] {
        execute(&engine, &sql).unwrap();
    }
    let error = execute(&engine, "SELECT SUM(d) FROM big").unwrap_err();
    assert!(error.to_string().contains("38 digits"), "{error}");
    assert_eq!(
        rows(&engine, "SELECT SUM(d) FROM big WHERE id = 1"),
        [[nines]]
    );
}

#[test]
fn products_round_and_quotients_round_half_away_from_zero() {
    let parse = |value| decimal::Decimal::parse(value).unwrap();
    let third = parse("1").divide(parse("3")).unwrap();
    assert_eq!(third.to_string(), "0.3333333333333333");
    assert_eq!(
        parse("-2").divide(parse("3")).unwrap().to_string(),
        "-0.6666666666666667"
    );
    // 32 fractional digits and 9 whole ones do not fit in 38.
    let wide = parse("99999.3333333333333333");
    let product = wide.multiply(wide).unwrap().to_string();
    assert!(product.starts_with("9999866667.11111"), "{product}");
    assert_eq!(
        parse("2.345")
            .round(2, decimal::Rounding::Nearest)
            .unwrap()
            .to_string(),
        "2.35"
    );
    assert_eq!(
        parse("-2.345")
            .round(2, decimal::Rounding::Nearest)
            .unwrap()
            .to_string(),
        "-2.35"
    );
    assert_eq!(
        parse("2.3")
            .round(3, decimal::Rounding::Nearest)
            .unwrap()
            .to_string(),
        "2.300"
    );
    assert!(decimal::Decimal::parse("1.2.3").is_err());
    assert!(decimal::Decimal::parse("").is_err());
}

#[test]
fn aggregates_that_differ_only_in_the_case_of_a_literal_stay_apart() {
    let (_directory, engine) = engine();
    for sql in [
        "CREATE TABLE grade (id INTEGER PRIMARY KEY, mark TEXT, points NUMERIC(6,2))",
        "INSERT INTO grade VALUES (1, 'A', 1.25), (2, 'a', 10), (3, 'A', 2)",
    ] {
        execute(&engine, sql).unwrap();
    }
    assert_eq!(
        rows(
            &engine,
            "SELECT SUM(CASE WHEN mark = 'A' THEN points END), SUM(CASE WHEN mark = 'a' THEN points END), ROUND(SUM(points), 4) FROM grade"
        ),
        [["3.25", "10", "13.2500"]]
    );
}
