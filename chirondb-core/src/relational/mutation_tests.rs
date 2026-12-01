//! UPDATE/DELETE candidate bounds and index probes: any row the server
//! accepted stays updatable and deletable, LIMIT on a mutation is refused, and
//! `IN (list)` / equality-plus-residual WHERE clauses use the scalar index.
use super::*;

// The wide-row fixtures reserve a large share of the process-wide SQL pool.
// Run them in a child process so parallel fixtures cannot starve them.
fn run_isolated(test_name: &str) -> bool {
    const CHILD: &str = "CHIRONDB_MUTATION_TEST_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(test_name) {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD, test_name)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated test {test_name} failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn statement(sql: &str, parameters: Vec<RelationalValue>) -> SqlExecutionRequest {
    SqlExecutionRequest {
        statements: vec![crate::SqlStatementRequest {
            sql: sql.into(),
            parameters,
        }],
        idempotency_key: None,
        retry_id: None,
    }
}

fn run(engine: &RelationalEngine, sql: &str) -> SqlResult {
    engine
        .execute(statement(sql, vec![]))
        .unwrap_or_else(|error| panic!("{sql}: {error}"))
        .response
        .results
        .remove(0)
}

fn affected(result: SqlResult) -> u64 {
    match result {
        SqlResult::Mutation { affected_rows } => affected_rows,
        other => panic!("expected a mutation result, got {other:?}"),
    }
}

fn integers(result: SqlResult) -> Vec<i64> {
    let SqlResult::Rows { rows, .. } = result else {
        panic!("expected rows");
    };
    rows.into_iter()
        .map(|row| match row[0] {
            RelationalValue::Integer(value) => value,
            ref other => panic!("expected an integer, got {other:?}"),
        })
        .collect()
}

fn sorted(mut values: Vec<i64>) -> Vec<i64> {
    values.sort_unstable();
    values
}

fn plan_operator(engine: &RelationalEngine, sql: &str) -> String {
    let SqlResult::Explain { plan } = run(engine, &format!("EXPLAIN {sql}")) else {
        panic!("expected a plan");
    };
    plan.into_iter()
        .find_map(|line| line.strip_prefix("operator=").map(str::to_string))
        .expect("plan names an operator")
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

#[test]
fn six_mib_row_can_be_inserted_updated_and_deleted() {
    if run_isolated("relational::mutation_tests::six_mib_row_can_be_inserted_updated_and_deleted") {
        return;
    }
    let (_directory, engine) = open();
    run(
        &engine,
        "CREATE TABLE sz (id TEXT PRIMARY KEY, n INTEGER, b TEXT)",
    );
    let big = || RelationalValue::Text("x".repeat(6 * 1024 * 1024));
    // Every 6 MiB version stays resident in the storage pool until a
    // checkpoint publishes it; checkpoint between scenarios so the fixture
    // measures mutation bounds, not overlay pressure.
    let insert = |id: &str| {
        engine.checkpoint().unwrap();
        engine
            .execute(statement(
                "INSERT INTO sz VALUES ($1, 0, $2)",
                vec![RelationalValue::Text(id.into()), big()],
            ))
            .unwrap();
    };
    insert("big");
    // The new image keeps the 6 MiB value; only `n` changes.
    assert_eq!(
        affected(run(&engine, "UPDATE sz SET n = 1 WHERE id = 'big'")),
        1
    );
    assert_eq!(
        integers(run(&engine, "SELECT n FROM sz WHERE id = 'big'")),
        vec![1]
    );
    assert_eq!(
        affected(run(&engine, "UPDATE sz SET b = 'small' WHERE id = 'big'")),
        1
    );
    engine
        .execute(statement(
            "UPDATE sz SET b = $1 WHERE id = 'big'",
            vec![big()],
        ))
        .unwrap();
    assert_eq!(affected(run(&engine, "DELETE FROM sz WHERE id = 'big'")), 1);
    // Unindexed predicate (scan path) and whole-table delete.
    insert("scan");
    assert_eq!(affected(run(&engine, "DELETE FROM sz WHERE n = 0")), 1);
    insert("all");
    assert_eq!(affected(run(&engine, "DELETE FROM sz")), 1);
    // RETURNING of a small column does not need the wide image in the result.
    insert("returning");
    assert_eq!(
        run(&engine, "DELETE FROM sz WHERE id = 'returning' RETURNING n"),
        SqlResult::Rows {
            columns: vec!["n".into()],
            column_types: vec![RelationalType::Integer],
            rows: vec![vec![RelationalValue::Integer(0)]],
        }
    );
    assert_eq!(integers(run(&engine, "SELECT COUNT(*) FROM sz")), vec![0]);
}

#[test]
fn indexed_equality_deletes_and_updates_thousands_of_wide_rows() {
    if run_isolated(
        "relational::mutation_tests::indexed_equality_deletes_and_updates_thousands_of_wide_rows",
    ) {
        return;
    }
    let (_directory, engine) = open();
    run(
        &engine,
        "CREATE TABLE passage (id INTEGER PRIMARY KEY, kb TEXT NOT NULL, flag BOOLEAN NOT NULL, body TEXT NOT NULL)",
    );
    run(&engine, "CREATE INDEX passage_kb ON passage (kb)");
    let body = "p".repeat(2_500);
    for start in (0..8_000).step_by(1_000) {
        let rows = (start..start + 1_000)
            .map(|id| format!("({id}, 'k{}', false, '{body}')", id % 2))
            .collect::<Vec<_>>()
            .join(",");
        run(&engine, &format!("INSERT INTO passage VALUES {rows}"));
    }
    // 4,000 rows of ~2.5 KB: far beyond what one candidate image buffer held.
    assert_eq!(
        affected(run(&engine, "DELETE FROM passage WHERE kb = 'k1'")),
        4_000
    );
    assert_eq!(
        integers(run(&engine, "SELECT COUNT(*) FROM passage")),
        vec![4_000]
    );
    // 2,000 rows (a ~5 MB write set) changed by one indexed UPDATE.
    assert_eq!(
        affected(run(
            &engine,
            "UPDATE passage SET flag = true WHERE kb = 'k0' AND id < 4000"
        )),
        2_000
    );
    assert_eq!(
        integers(run(
            &engine,
            "SELECT COUNT(*) FROM passage WHERE flag = true"
        )),
        vec![2_000]
    );
}

fn db_execute(db: &crate::Db, sql: &str, parameters: Vec<RelationalValue>) -> Result<SqlResult> {
    db.execute_sql(statement(sql, parameters))
        .map(|mut response| response.results.remove(0))
}

/// Runs `operation` until it succeeds, retrying only errors marked retryable,
/// each attempt within `deadline` of the first.
fn with_retries<T>(deadline: Duration, mut operation: impl FnMut() -> Result<T>) -> (T, usize) {
    let stop = Instant::now() + deadline;
    let mut retries = 0;
    loop {
        match operation() {
            Ok(value) => return (value, retries),
            Err(error) if error.detail().retryable && Instant::now() < stop => {
                retries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => panic!("failed after {retries} retries: {error}"),
        }
    }
}

/// A client inserting large rows one after another through `Db` (the
/// server path, with background checkpoints and audit projection) must make
/// progress, retrying at most what it is told is retryable.
fn sequential_wide_inserts_make_progress(test_name: &str, profile_gib: Option<u64>) {
    if run_isolated(test_name) {
        return;
    }
    if let Some(gib) = profile_gib {
        crate::resource_profile::install(crate::resource_profile::ResourceProfile::from_limits(
            gib * 1024 * 1024 * 1024,
            8,
        ));
    }
    let directory = tempfile::tempdir().unwrap();
    let db = crate::Db::open(directory.path()).unwrap();
    db_execute(
        &db,
        "CREATE TABLE sz (id BIGINT PRIMARY KEY, n INTEGER, b TEXT)",
        vec![],
    )
    .unwrap();
    let started = Instant::now();
    let mut retries = 0;
    for id in 0..12 {
        let ((), attempt_retries) = with_retries(Duration::from_secs(40), || {
            db_execute(
                &db,
                "INSERT INTO sz VALUES ($1, 0, $2)",
                vec![
                    RelationalValue::Integer(id),
                    RelationalValue::Text("x".repeat(6 * 1024 * 1024)),
                ],
            )
            .map(|_| ())
        });
        retries += attempt_retries;
    }
    println!(
        "12 x 6 MiB inserts in {:.1} s with {retries} retries",
        started.elapsed().as_secs_f64()
    );
    let (count, _) = with_retries(Duration::from_secs(40), || {
        db_execute(&db, "SELECT COUNT(*) FROM sz", vec![])
    });
    assert_eq!(integers(count), vec![12]);
}

#[test]
fn sequential_wide_inserts_make_progress_under_the_default_profile() {
    sequential_wide_inserts_make_progress(
        "relational::mutation_tests::sequential_wide_inserts_make_progress_under_the_default_profile",
        None,
    );
}

#[test]
fn sequential_wide_inserts_make_progress_under_a_two_gib_profile() {
    sequential_wide_inserts_make_progress(
        "relational::mutation_tests::sequential_wide_inserts_make_progress_under_a_two_gib_profile",
        Some(2),
    );
}

/// The deterministic form of the two-GiB case. The client waits after each
/// insert until its commit markers are durable and no checkpoint is running,
/// so every checkpoint runs alone over a settled overlay: four wide rows make
/// the first, the next four (on top of a base) the second. That second
/// checkpoint must fit in the storage pool; when it did not, the overlay kept
/// growing past the size any checkpoint fits, and every retry of the refused
/// insert started a checkpoint that failed the same way.
#[test]
fn wide_inserts_make_progress_when_each_checkpoint_runs_alone_under_a_two_gib_profile() {
    if run_isolated(
        "relational::mutation_tests::wide_inserts_make_progress_when_each_checkpoint_runs_alone_under_a_two_gib_profile",
    ) {
        return;
    }
    crate::resource_profile::install(crate::resource_profile::ResourceProfile::from_limits(
        2 * 1024 * 1024 * 1024,
        8,
    ));
    let directory = tempfile::tempdir().unwrap();
    let db = crate::Db::open(directory.path()).unwrap();
    let engine = db.relational_engine();
    db_execute(
        &db,
        "CREATE TABLE sz (id BIGINT PRIMARY KEY, n INTEGER, b TEXT)",
        vec![],
    )
    .unwrap();
    let settle = || {
        db.flush_wals().unwrap();
        while engine
            .checkpoint_worker
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    for id in 0..12 {
        with_retries(Duration::from_secs(40), || {
            let result = db_execute(
                &db,
                "INSERT INTO sz VALUES ($1, 0, $2)",
                vec![
                    RelationalValue::Integer(id),
                    RelationalValue::Text("x".repeat(6 * 1024 * 1024)),
                ],
            );
            settle();
            result
        });
    }
    let (count, _) = with_retries(Duration::from_secs(40), || {
        db_execute(&db, "SELECT COUNT(*) FROM sz", vec![])
    });
    assert_eq!(integers(count), vec![12]);
}

#[test]
fn limit_on_update_and_delete_is_rejected() {
    let (_directory, engine) = open();
    run(&engine, "CREATE TABLE t (id INTEGER PRIMARY KEY, kb TEXT)");
    run(&engine, "INSERT INTO t VALUES (1, 'a'), (2, 'a'), (3, 'a')");
    for sql in [
        "DELETE FROM t WHERE kb = 'a' LIMIT 1",
        "UPDATE t SET kb = 'b' WHERE kb = 'a' LIMIT 1",
    ] {
        let error = engine.execute(statement(sql, vec![])).err().unwrap();
        assert!(
            matches!(&error, GaussError::InvalidRequest(message)
                if message.starts_with("unsupported SQL") && message.contains("LIMIT")),
            "{sql}: {error:?}"
        );
    }
    assert_eq!(
        integers(run(&engine, "SELECT COUNT(*) FROM t WHERE kb = 'a'")),
        vec![3]
    );
}

fn seed_keyed(engine: &RelationalEngine) {
    run(
        engine,
        "CREATE TABLE item (id BIGINT PRIMARY KEY, kb TEXT, ord INTEGER, note TEXT)",
    );
    run(engine, "CREATE INDEX item_kb ON item (kb)");
    for start in (0..3_000).step_by(500) {
        let rows = (start..start + 500)
            .map(|id| {
                let note = if id % 7 == 0 {
                    "NULL".to_string()
                } else {
                    format!("'n{}'", id % 5)
                };
                format!("({id}, 'k{}', {}, {note})", id % 4, id % 10)
            })
            .collect::<Vec<_>>()
            .join(",");
        run(engine, &format!("INSERT INTO item VALUES {rows}"));
    }
}

#[test]
fn primary_key_in_list_uses_the_index_and_matches_a_scan() {
    let (_directory, engine) = open();
    seed_keyed(&engine);
    // 1,000 keys: duplicates, a NULL and keys beyond the table.
    let mut keys = (0..990)
        .map(|key| (key * 3).to_string())
        .collect::<Vec<_>>();
    keys.extend(["0", "3", "NULL", "999999", "-5"].map(str::to_string));
    keys.extend((0..5).map(|key| (key * 3 + 1).to_string()));
    let list = keys.join(", ");
    let mut expected = (0..990)
        .map(|key| key * 3)
        .filter(|key| *key < 3_000)
        .chain((0..5).map(|key| key * 3 + 1))
        .collect::<Vec<_>>();
    expected.sort_unstable();
    expected.dedup();
    let select = format!("SELECT id FROM item WHERE id IN ({list})");
    assert_eq!(plan_operator(&engine, &select), "relational_index_lookup");
    assert_eq!(sorted(integers(run(&engine, &select))), expected);
    assert_eq!(
        integers(run(
            &engine,
            &format!("SELECT COUNT(*) FROM item WHERE id IN ({list})")
        )),
        vec![expected.len() as i64]
    );
    assert_eq!(
        integers(run(
            &engine,
            &format!("SELECT id FROM item WHERE id IN ({list}) ORDER BY id DESC LIMIT 3")
        )),
        expected.iter().rev().take(3).copied().collect::<Vec<_>>()
    );
    // Parameters are evaluated once for the probe as well.
    let parameters = (0..1_000)
        .map(|key| RelationalValue::Integer(key * 2))
        .collect::<Vec<_>>();
    let placeholders = (1..=1_000)
        .map(|index| format!("${index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let parameterized = format!("SELECT COUNT(*) FROM item WHERE id IN ({placeholders})");
    let result = engine
        .execute(statement(&parameterized, parameters.clone()))
        .unwrap()
        .response
        .results
        .remove(0);
    assert_eq!(integers(result), vec![1_000]);
    let updated = engine
        .execute(statement(
            &format!("UPDATE item SET note = 'touched' WHERE id IN ({placeholders})"),
            parameters.clone(),
        ))
        .unwrap()
        .response
        .results
        .remove(0);
    assert_eq!(affected(updated), 1_000);
    assert_eq!(
        integers(run(
            &engine,
            "SELECT COUNT(*) FROM item WHERE note = 'touched'"
        )),
        vec![1_000]
    );
    assert_eq!(
        affected(run(
            &engine,
            &format!("DELETE FROM item WHERE id IN ({list})")
        )),
        expected.len() as u64
    );
    assert_eq!(
        integers(run(&engine, "SELECT COUNT(*) FROM item")),
        vec![3_000 - expected.len() as i64]
    );
}

#[test]
fn secondary_in_list_and_equality_with_residual_match_a_scan() {
    let (_directory, engine) = open();
    seed_keyed(&engine);
    // Every probed shape is compared with the same predicate on an unindexed
    // copy of the column, which can only scan.
    run(&engine, "ALTER TABLE item ADD COLUMN kb_copy TEXT");
    run(&engine, "UPDATE item SET kb_copy = kb");
    let cases = [
        ("kb IN ('k1', 'k3', 'k1', 'missing')", true),
        ("kb = 'k1' AND ord > 5", true),
        ("ord > 5 AND kb = 'k1'", true),
        ("kb = 'k2' AND (ord < 2 OR ord > 8)", true),
        ("kb = 'k2' AND note IS NULL", true),
        ("kb = 'k2' AND note IN ('n1', 'n2')", true),
        ("(kb = 'k3') AND (ord = 3) AND id >= 1000", true),
        ("kb = 'k0' AND NOT (ord = 0)", true),
        ("id = 12 AND kb = 'k0'", true),
        ("id = 12 AND kb = 'k1'", true),
        ("kb = 'k1' AND kb = 'k2'", true),
        ("kb IN ('k1', NULL) AND ord = 1", true),
        ("kb NOT IN ('k1', 'k2')", false),
        ("kb = 'k1' OR ord = 3", false),
    ];
    for (predicate, indexed) in cases {
        let scan_predicate = predicate.replace("kb ", "kb_copy ");
        let probe = format!("SELECT id FROM item WHERE {predicate}");
        let scan = format!("SELECT id FROM item WHERE {scan_predicate}");
        assert_eq!(
            plan_operator(&engine, &probe),
            if indexed {
                "relational_index_lookup"
            } else {
                "relational_scan"
            },
            "{predicate}"
        );
        // `id = 12` keeps the primary-key probe in the comparison query.
        if !predicate.starts_with("id =") {
            assert_eq!(
                plan_operator(&engine, &scan),
                "relational_scan",
                "{predicate}"
            );
        }
        let expected = sorted(integers(run(&engine, &scan)));
        assert_eq!(
            sorted(integers(run(&engine, &probe))),
            expected,
            "{predicate}"
        );
        assert_eq!(
            integers(run(
                &engine,
                &format!("SELECT COUNT(*) FROM item WHERE {predicate}")
            )),
            vec![expected.len() as i64],
            "{predicate}"
        );
        assert_eq!(
            integers(run(
                &engine,
                &format!("SELECT id FROM item WHERE {predicate} ORDER BY ord, id LIMIT 5")
            )),
            integers(run(
                &engine,
                &format!("SELECT id FROM item WHERE {scan_predicate} ORDER BY ord, id LIMIT 5")
            )),
            "{predicate}"
        );
        let grouped = |predicate: &str| {
            let SqlResult::Rows { mut rows, .. } = run(
                &engine,
                &format!(
                    "SELECT kb_copy, SUM(ord), COUNT(note) FROM item WHERE {predicate} GROUP BY kb_copy"
                ),
            ) else {
                panic!("expected rows");
            };
            rows.sort_by_key(|row| format!("{row:?}"));
            rows
        };
        assert_eq!(grouped(predicate), grouped(&scan_predicate), "{predicate}");
    }
    // Mutations through the probe change exactly the scan's rows.
    let expected = sorted(integers(run(
        &engine,
        "SELECT id FROM item WHERE kb_copy = 'k1' AND ord > 5",
    )));
    assert_eq!(
        sorted(integers(run(
            &engine,
            "UPDATE item SET note = 'probe' WHERE kb = 'k1' AND ord > 5 RETURNING id"
        ))),
        expected
    );
    assert_eq!(
        sorted(integers(run(
            &engine,
            "SELECT id FROM item WHERE note = 'probe'"
        ))),
        expected
    );
    assert_eq!(
        sorted(integers(run(
            &engine,
            "DELETE FROM item WHERE kb IN ('k1', 'k2') AND note = 'probe' RETURNING id"
        ))),
        expected
    );
    assert_eq!(
        integers(run(&engine, "SELECT COUNT(*) FROM item")),
        vec![3_000 - expected.len() as i64]
    );
}
