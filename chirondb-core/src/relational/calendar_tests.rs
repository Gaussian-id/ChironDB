//! Calendar dates, intervals and casts, with the results PostgreSQL gives
//! under `TimeZone = 'UTC'`.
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

fn run(engine: &RelationalEngine, sql: &str) {
    engine
        .execute(request(sql))
        .unwrap_or_else(|error| panic!("{sql}: {error}"));
}

fn rows(engine: &RelationalEngine, sql: &str) -> Vec<Vec<RelationalValue>> {
    let response = engine
        .execute(request(sql))
        .unwrap_or_else(|error| panic!("{sql}: {error}"))
        .response;
    let SqlResult::Rows { rows, .. } = &response.results[0] else {
        panic!("{sql} must return rows");
    };
    rows.clone()
}

/// A one-row table, so that an expression can be selected on its own.
fn open_one() -> (tempfile::TempDir, Arc<RelationalEngine>) {
    let (directory, engine) = open();
    run(
        &engine,
        "CREATE TABLE one (id INTEGER PRIMARY KEY, n INTEGER, f DOUBLE PRECISION, p NUMERIC(6,2), \
         s TEXT, d DATE, ts TIMESTAMPTZ, missing TIMESTAMPTZ)",
    );
    run(
        &engine,
        "INSERT INTO one VALUES (1, 7, 2.5, 12.35, ' 42 ', '2024-01-31', \
         '2024-02-29T23:59:59.5Z', NULL)",
    );
    (directory, engine)
}

fn one(engine: &RelationalEngine, expression: &str) -> RelationalValue {
    rows(engine, &format!("SELECT {expression} FROM one"))[0][0].clone()
}

fn text(value: &str) -> RelationalValue {
    RelationalValue::Text(value.into())
}

fn time(value: &str) -> RelationalValue {
    RelationalValue::TimestampUtc(value.into())
}

fn date(value: &str) -> RelationalValue {
    RelationalValue::Date(value.into())
}

fn decimal(value: &str) -> RelationalValue {
    RelationalValue::Decimal(value.into())
}

fn at(value: &str) -> chrono::NaiveDateTime {
    calendar::parse_moment(value).unwrap()
}

#[test]
fn date_trunc_and_time_bucket_follow_the_calendar() {
    for (unit, input, expected) in [
        ("second", "1969-12-31T23:59:59.5Z", "1969-12-31 23:59:59"),
        ("minute", "2024-02-29T23:59:59Z", "2024-02-29 23:59:00"),
        ("HOUR", "2024-02-29T23:59:59Z", "2024-02-29 23:00:00"),
        ("day", "1969-07-20T20:17:40Z", "1969-07-20"),
        ("week", "2021-01-01", "2020-12-28"),
        ("week", "2026-12-20T23:00:00Z", "2026-12-14"),
        ("Month", "2024-02-29T23:59:59Z", "2024-02-01"),
        ("quarter", "2024-12-31", "2024-10-01"),
        ("year", "1969-12-31", "1969-01-01"),
    ] {
        assert_eq!(
            calendar::date_trunc(unit, at(input)).unwrap(),
            at(expected),
            "{unit} {input}"
        );
    }
    for (width, input, expected) in [
        ("1 month", "2024-02-29T23:59:59Z", "2024-02-01"),
        ("2 months", "1999-12-15", "1999-11-01"),
        ("1 quarter", "2024-05-05", "2024-04-01"),
        ("1 year", "1969-12-31", "1969-01-01"),
        ("5 years", "1999-12-31", "1995-01-01"),
        ("1 week", "2000-01-02T23:59:59Z", "1999-12-27"),
        ("90 minutes", "2016-01-01T01:40:00Z", "2016-01-01 01:30:00"),
    ] {
        assert_eq!(
            calendar::time_bucket(calendar::parse_interval(width).unwrap(), at(input)).unwrap(),
            at(expected),
            "{width} {input}"
        );
    }

    let (_directory, engine) = open_one();
    assert_eq!(
        one(&engine, "DATE_TRUNC('MONTH', ts)"),
        time("2024-02-01T00:00:00Z")
    );
    assert_eq!(
        one(&engine, "DATE_TRUNC('quarter', d)::DATE"),
        date("2024-01-01")
    );
    assert_eq!(
        one(&engine, "DATE_TRUNC('month', missing)"),
        RelationalValue::Null
    );
    for width in ["'1 month'", "INTERVAL '1 month'", "'1 month'::interval"] {
        assert_eq!(
            one(&engine, &format!("time_bucket({width}, ts)")),
            time("2024-02-01T00:00:00Z"),
            "{width}"
        );
    }
}

#[test]
fn extract_reads_iso_weeks_and_prints_whole_numbers() {
    for (field, input, expected) in [
        ("year", "2026-12-22", 2026),
        ("quarter", "2026-12-22", 4),
        ("month", "2026-12-22", 12),
        ("day", "2024-02-29", 29),
        // The last week of 2020 has days in 2021; the first of 2025 begins in 2024.
        ("week", "2021-01-01", 53),
        ("week", "2024-12-30", 1),
        ("dow", "2026-12-20", 0),
        ("isodow", "2026-12-20", 7),
        ("DOW", "2021-01-01", 5),
        ("doy", "2024-12-31", 366),
        ("hour", "1969-07-20T20:17:40Z", 20),
        ("minute", "1969-07-20T20:17:40Z", 17),
    ] {
        assert_eq!(
            calendar::part(field, at(input)).unwrap(),
            RelationalValue::Integer(expected),
            "{field} {input}"
        );
    }
    let (_directory, engine) = open_one();
    let float = RelationalValue::Float;
    assert_eq!(one(&engine, "EXTRACT(SECOND FROM ts)"), float(59.5));
    assert_eq!(
        one(
            &engine,
            "EXTRACT(EPOCH FROM '1969-12-31T23:59:59.5Z'::TIMESTAMPTZ)"
        ),
        float(-0.5)
    );
    assert_eq!(
        one(&engine, "DATE_PART('doy', ts)"),
        RelationalValue::Integer(60)
    );
    assert_eq!(
        one(&engine, "EXTRACT(YEAR FROM missing)"),
        RelationalValue::Null
    );
    // The expression Chiron Semantic uses for a year and month key.
    assert_eq!(
        one(
            &engine,
            "CAST((EXTRACT(YEAR FROM ts)::varchar || TO_CHAR(ts, 'MM')) as INTEGER)"
        ),
        RelationalValue::Integer(202_402)
    );
}

#[test]
fn intervals_clamp_to_the_end_of_the_month() {
    let (_directory, engine) = open_one();
    for (expression, expected) in [
        ("d + '1 month'::interval", "2024-02-29T00:00:00Z"),
        ("'1 month'::interval + d", "2024-02-29T00:00:00Z"),
        ("(d + CAST('1 months' AS INTERVAL))", "2024-02-29T00:00:00Z"),
        ("d + INTERVAL '1' MONTH", "2024-02-29T00:00:00Z"),
        ("d - INTERVAL '2 MONTHS'", "2023-11-30T00:00:00Z"),
        // Months are added before days.
        ("d + INTERVAL '1 month 1 day'", "2024-03-01T00:00:00Z"),
        ("d + INTERVAL '-1 year'", "2023-01-31T00:00:00Z"),
        ("ts + INTERVAL '1 year'", "2025-02-28T23:59:59.500Z"),
        (
            "ts + INTERVAL '1 DAY' - INTERVAL '2 hours'",
            "2024-03-01T21:59:59.500Z",
        ),
        // Weeks that start on Sunday, as Chiron Semantic writes them.
        (
            "( DATE_TRUNC('WEEK', d + INTERVAL '1 DAY') - INTERVAL '1 DAY' )",
            "2024-01-28T00:00:00Z",
        ),
    ] {
        assert_eq!(one(&engine, expression), time(expected), "{expression}");
    }
    assert_eq!(
        one(&engine, "missing + '1 day'::interval"),
        RelationalValue::Null
    );
    assert_eq!(
        rows(
            &engine,
            "UPDATE one SET ts = ts + '1 month'::interval, d = (d - '1 day'::interval)::DATE \
             WHERE ts < '2024-02-29'::DATE + '1 day'::interval RETURNING ts, d"
        ),
        [vec![time("2024-03-29T23:59:59.500Z"), date("2024-01-30")]]
    );
}

#[test]
fn to_char_prints_labels_as_postgresql_does() {
    let at = at("2026-12-22T09:05:07Z");
    for (pattern, expected) in [
        ("YYYY-MM-DD HH24:MI:SS", "2026-12-22 09:05:07"),
        ("Day", "Tuesday  "),
        ("Month", "December "),
        ("Dy DD Mon", "Tue 22 Dec"),
        ("MON dy", "DEC tue"),
        ("YYYY-\"Q\"Q", "2026-Q4"),
        ("\"week\" IW, DDD", "week 52, 356"),
    ] {
        assert_eq!(
            calendar::to_char(at, pattern).unwrap(),
            expected,
            "{pattern}"
        );
    }
    for pattern in ["HH12", "YY", "dAY", "FMDay", "D"] {
        assert!(calendar::to_char(at, pattern).is_err(), "{pattern}");
    }
}

#[test]
fn casts_of_columns_and_expressions_follow_postgresql() {
    let (_directory, engine) = open_one();
    let int = RelationalValue::Integer;
    for (expression, expected) in [
        ("s::INTEGER", int(42)),
        // A float rounds half to even, a decimal half away from zero.
        ("f::INTEGER", int(2)),
        ("(f + 1)::BIGINT", int(4)),
        ("2.5::INTEGER", int(3)),
        ("CAST(-2.5 AS INTEGER)", int(-3)),
        ("p::INTEGER", int(12)),
        ("(n > 3)::INTEGER", int(1)),
        ("n::BOOLEAN", RelationalValue::Boolean(true)),
        ("'yes'::BOOLEAN", RelationalValue::Boolean(true)),
        ("n::FLOAT", RelationalValue::Float(7.0)),
        ("CAST(p AS DOUBLE PRECISION)", RelationalValue::Float(12.35)),
        ("p::NUMERIC(6,1)", decimal("12.4")),
        ("f::NUMERIC(6,0)", decimal("3")),
        (
            "'12345678901234567890.123'::NUMERIC(38,2)",
            decimal("12345678901234567890.12"),
        ),
        ("'9.999'::NUMERIC(6,2)", decimal("10.00")),
        ("n::VARCHAR", text("7")),
        ("s::VARCHAR(2)", text(" 4")),
        ("d::TEXT", text("2024-01-31")),
        ("ts::TEXT", text("2024-02-29 23:59:59.5+00")),
        ("ts::DATE", date("2024-02-29")),
        ("d::TIMESTAMPTZ", time("2024-01-31T00:00:00Z")),
        (
            "'2024-02-01 07:30:00'::TIMESTAMP",
            time("2024-02-01T07:30:00Z"),
        ),
        (
            "'2024-02-01 07:30:00+07'::TIMESTAMPTZ",
            time("2024-02-01T00:30:00Z"),
        ),
        ("missing::DATE", RelationalValue::Null),
        ("ROUND(f)", RelationalValue::Float(2.0)),
        ("ROUND(p, 1)", decimal("12.4")),
        ("ROUND('-12.35'::NUMERIC(6,2), 1)", decimal("-12.4")),
        ("CEIL(p)", decimal("13")),
        ("CEIL('99.99'::NUMERIC(4,2))", decimal("100")),
        ("CEIL(-f)", RelationalValue::Float(-2.0)),
        ("FLOOR(-f)", RelationalValue::Float(-3.0)),
        ("STRPOS('chiron', 'ro')", int(4)),
        ("POSITION('x' IN 'chiron')", int(0)),
        ("REVERSE('añb')", text("bña")),
    ] {
        assert_eq!(one(&engine, expression), expected, "{expression}");
    }
    for expression in [
        "'x'::INTEGER",
        "'2024-02-30'::DATE",
        "'soon'::TIMESTAMPTZ",
        "'maybe'::BOOLEAN",
        "(n * 100000)::SMALLINT",
        "p::NUMERIC(3,2)",
    ] {
        let sql = format!("SELECT {expression} FROM one");
        assert!(engine.execute(request(&sql)).is_err(), "{sql} must fail");
    }
}

#[test]
fn dates_and_timestamps_compare_at_midnight_with_and_without_an_index() {
    let (_directory, engine) = open();
    run(
        &engine,
        "CREATE TABLE ev (id INTEGER PRIMARY KEY, d DATE, ts TIMESTAMPTZ)",
    );
    run(
        &engine,
        "INSERT INTO ev VALUES (1, '2024-02-29', '2024-02-29T00:00:00Z'), \
         (2, '2024-03-01', '2024-03-01T12:00:00Z'), (3, NULL, NULL), (4, '2024-05-05', NULL)",
    );
    for indexed in [false, true] {
        if indexed {
            run(&engine, "CREATE INDEX ev_d ON ev (d)");
            run(&engine, "CREATE INDEX ev_ts ON ev (ts)");
        }
        for (predicate, expected) in [
            ("ts = '2024-02-29'::DATE", vec![1]),
            ("'2024-02-29'::DATE = ts", vec![1]),
            ("ts IN ('2024-02-29'::DATE, '2024-03-01'::DATE)", vec![1]),
            ("ts >= '2024-03-01'::DATE", vec![2]),
            ("d = '2024-02-29 00:00:00+00'::TIMESTAMPTZ", vec![1]),
            ("d = '2024-02-29 12:00:00+00'::TIMESTAMPTZ", vec![]),
            ("d < '2024-03-01 12:00:00+00'::TIMESTAMPTZ", vec![1, 2]),
            (
                "ts BETWEEN '2024-02-29'::DATE AND '2024-03-01'::DATE",
                vec![1],
            ),
            ("d = ts", vec![1]),
            ("d < ts", vec![2]),
            ("DATE_TRUNC('day', ts) = d", vec![1, 2]),
            // A bare literal takes the type of the computed side.
            ("DATE_TRUNC('month', ts) = '2024-03-01T00:00:00Z'", vec![2]),
            ("COALESCE(ts, d) > '2024-05-04'::DATE", vec![4]),
            ("CASE WHEN d = ts THEN TRUE ELSE FALSE END", vec![1]),
        ] {
            let sql = format!("SELECT id FROM ev WHERE {predicate} ORDER BY id");
            let expected = expected
                .into_iter()
                .map(|id| vec![RelationalValue::Integer(id)])
                .collect::<Vec<_>>();
            assert_eq!(rows(&engine, &sql), expected, "indexed={indexed} {sql}");
        }
    }
    assert_eq!(
        rows(&engine, "SELECT COALESCE(ts, d) FROM ev WHERE id = 4"),
        [vec![time("2024-05-05T00:00:00Z")]]
    );
    // Parameters keep their own type too.
    let mut typed = request("SELECT id FROM ev WHERE ts = $1");
    typed.statements[0].parameters = vec![date("2024-02-29")];
    let response = engine.execute(typed).unwrap().response;
    assert!(matches!(&response.results[0], SqlResult::Rows { rows, .. }
        if rows == &vec![vec![RelationalValue::Integer(1)]]));
    assert_eq!(
        rows(
            &engine,
            "SELECT DATE_TRUNC('month', d)::DATE AS m, MAX(ts) FROM ev WHERE d IS NOT NULL \
             GROUP BY 1 HAVING MAX(ts) >= '2024-02-29'::DATE ORDER BY 1"
        ),
        [
            vec![date("2024-02-01"), time("2024-02-29T00:00:00Z")],
            vec![date("2024-03-01"), time("2024-03-01T12:00:00Z")],
        ]
    );
    assert_eq!(
        rows(
            &engine,
            "DELETE FROM ev WHERE ts = '2024-02-29'::DATE RETURNING id"
        ),
        [vec![RelationalValue::Integer(1)]]
    );
    run(
        &engine,
        "INSERT INTO ev VALUES (5, NULL, '2024-06-01'::DATE)",
    );
    assert_eq!(
        rows(&engine, "SELECT ts FROM ev WHERE id = 5"),
        [vec![time("2024-06-01T00:00:00Z")]]
    );
}

#[test]
fn unsupported_date_syntax_is_refused_as_unsupported() {
    let (_directory, engine) = open_one();
    for expression in [
        "'1 day'::interval",
        "INTERVAL '1 day'",
        "ts * INTERVAL '1 day'",
        "ts > INTERVAL '1 day'",
        "INTERVAL '1 day' + INTERVAL '1 day'",
        "ts + INTERVAL '1-2' YEAR TO MONTH",
        "ts + '01:00:00'::interval",
        "ts + '1.5 days'::interval",
        "ts - ts",
        "time_bucket('1 month 1 day', ts)",
        "DATE_TRUNC('century', ts)",
        "EXTRACT(CENTURY FROM ts)",
        "DATE_PART(s, ts)",
        "TO_CHAR(ts, 'HH12')",
        "CURRENT_DATE",
        "NOW()",
        "ROUND(n, -1)",
    ] {
        let sql = format!("SELECT {expression} FROM one");
        let Err(error) = engine.execute(request(&sql)) else {
            panic!("{sql} must fail");
        };
        assert_eq!(error.postgres_sqlstate(), "0A000", "{sql}: {error}");
    }
}

/// Authorization reads the table list from the statement, so a subquery inside
/// any expression kind must be listed even though execution refuses it.
#[test]
fn every_expression_kind_reports_the_tables_beneath_it() {
    let inner = "(SELECT x FROM hidden)";
    for expression in [
        format!("{inner}::DATE"),
        format!("EXTRACT(YEAR FROM {inner})"),
        format!("CEIL({inner})"),
        format!("FLOOR({inner})"),
        format!("POSITION({inner} IN 'a')"),
        format!("DATE_TRUNC('month', {inner})"),
        format!("CASE WHEN TRUE THEN {inner} END"),
    ] {
        let sql = format!("SELECT {expression} FROM shown");
        let tables = RelationalEngine::analyze_statement(&sql)
            .unwrap_or_else(|error| panic!("{sql}: {error}"))
            .tables;
        assert!(tables.contains(&"hidden".to_string()), "{sql}: {tables:?}");
    }
}
