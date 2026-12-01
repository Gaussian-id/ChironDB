//! A checkpoint installs its base even when the table changed after capture:
//! post-capture row chains and index memberships stay in the overlay. Every
//! test pauses a real checkpoint between capture and install and compares the
//! engine with a twin that ran the same statements without any checkpoint.
use super::*;

fn statement(sql: &str) -> SqlExecutionRequest {
    SqlExecutionRequest {
        statements: vec![crate::SqlStatementRequest {
            sql: sql.into(),
            parameters: vec![],
        }],
        idempotency_key: None,
        retry_id: None,
    }
}

fn context() -> AuditContext {
    AuditContext {
        principal_id: "overlay-test".into(),
        tenant_id: None,
        transport: "test".into(),
        request_id: None,
    }
}

fn open(directory: &Path) -> Arc<RelationalEngine> {
    RelationalEngine::open(directory, TransactionJournal::open(directory).unwrap()).unwrap()
}

/// The outcome a client sees: rows, or the stable error code.
fn outcome(result: Result<SqlResult>) -> String {
    match result {
        Ok(SqlResult::Rows { rows, .. }) => format!("{rows:?}"),
        Ok(SqlResult::Mutation { affected_rows }) => format!("affected {affected_rows}"),
        Ok(other) => format!("{other:?}"),
        Err(error) => format!("error {}", error.detail().code),
    }
}

fn run(engine: &RelationalEngine, sql: &str) -> String {
    outcome(
        engine
            .execute(statement(sql))
            .map(|mut execution| execution.response.results.remove(0)),
    )
}

const SCHEMA: &str = "CREATE TABLE t (id BIGINT PRIMARY KEY, k TEXT UNIQUE, v INTEGER, note TEXT)";

/// Full contents plus every secondary- and unique-index probe the tests use.
fn queries() -> Vec<String> {
    let mut queries = vec![
        "SELECT id, k, v, note FROM t ORDER BY id".to_string(),
        "SELECT COUNT(*) FROM t".to_string(),
    ];
    queries.extend((0..10).map(|v| format!("SELECT id FROM t WHERE v = {v} ORDER BY id")));
    queries.extend((0..80).map(|k| format!("SELECT id, v FROM t WHERE k = 'k{k}'")));
    queries
}

fn fingerprint(engine: &RelationalEngine) -> Vec<String> {
    queries().iter().map(|sql| run(engine, sql)).collect()
}

/// Contents, count and the secondary-index probes: a session bounds the number
/// of statements it accepts, so the unique-key probes stay out.
fn interactive_fingerprint(engine: &RelationalEngine, handle: &str) -> Vec<String> {
    queries()
        .iter()
        .take(12)
        .map(|sql| {
            outcome(
                engine
                    .execute_interactive(handle, statement(sql), &context())
                    .map(|mut response| response.results.remove(0)),
            )
        })
        .collect()
}

fn plan(engine: &RelationalEngine, sql: &str) -> String {
    run(engine, &format!("EXPLAIN {sql}"))
}

/// Runs a real checkpoint on another thread, paused after its segments are
/// written and before install, while `during` runs; then installs it.
/// Returns the capture sequence.
fn with_paused_checkpoint(
    directory: &Path,
    engine: &Arc<RelationalEngine>,
    during: impl FnOnce(),
) -> u64 {
    let marker = directory.join("checkpoint-marker");
    let release = directory.join("checkpoint-release");
    let _ = fs::remove_file(&marker);
    let _ = fs::remove_file(&release);
    let env = crate::failpoint::test_env(
        "pause:relational_checkpoint.after_segments",
        &marker,
        &release,
    );
    let captured = engine.state.read().sequence;
    let worker_engine = Arc::clone(engine);
    let worker = std::thread::spawn(move || worker_engine.checkpoint());
    let deadline = Instant::now() + Duration::from_secs(30);
    while !marker.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let paused = marker.exists();
    let during = std::panic::catch_unwind(std::panic::AssertUnwindSafe(during));
    fs::write(&release, b"continue").unwrap();
    let checkpoint = worker.join().unwrap();
    drop(env);
    if let Err(panic) = during {
        std::panic::resume_unwind(panic);
    }
    assert!(paused, "checkpoint did not reach the install boundary");
    checkpoint.unwrap();
    captured
}

fn installed_sequence(engine: &RelationalEngine) -> Option<u64> {
    engine
        .state
        .read()
        .tables
        .get("t")
        .unwrap()
        .rows
        .installed_sequence()
}

fn overlay_rows(engine: &RelationalEngine) -> usize {
    engine
        .state
        .read()
        .tables
        .get("t")
        .unwrap()
        .rows
        .changed_row_ids()
        .count()
}

#[test]
fn concurrent_commits_survive_install_and_restart() {
    let directory = tempfile::tempdir().unwrap();
    let twin_directory = tempfile::tempdir().unwrap();
    let engine = open(directory.path());
    let twin = open(twin_directory.path());
    let both = |sql: &str| {
        let left = run(&engine, sql);
        assert_eq!(left, run(&twin, sql), "{sql}");
        left
    };
    both(SCHEMA);
    both("CREATE INDEX t_v ON t (v)");
    let seed = (1..=200)
        .map(|id| format!("({id}, 'k{id}', {}, 'seed')", id % 5))
        .collect::<Vec<_>>()
        .join(",");
    both(&format!("INSERT INTO t VALUES {seed}"));
    let before = fingerprint(&engine);
    let before_checkpoint = engine.state.read().retained_bytes();
    let older = engine.begin_interactive(&context()).unwrap();
    assert_eq!(
        interactive_fingerprint(&engine, &older.handle),
        before[..12]
    );
    let mut middle = None;
    let mut middle_view = Vec::new();
    let captured = with_paused_checkpoint(directory.path(), &engine, || {
        for sql in [
            "INSERT INTO t VALUES (1001, 'k1001', 1, 'new')",
            "UPDATE t SET note = 'touched' WHERE id = 2",
            "UPDATE t SET v = 9 WHERE id = 3",
            "UPDATE t SET k = 'k3b' WHERE id = 3",
            "DELETE FROM t WHERE id = 4",
            "INSERT INTO t VALUES (4, 'k4', 4, 'again')",
            "DELETE FROM t WHERE id = 5",
        ] {
            assert_eq!(both(sql), "affected 1", "{sql}");
        }
        let handle = engine.begin_interactive(&context()).unwrap();
        middle_view = interactive_fingerprint(&engine, &handle.handle);
        middle = Some(handle);
        // Unique keys are enforced across the old base and the new overlay.
        for sql in [
            "INSERT INTO t VALUES (2000, 'k1', 0, 'dup base')",
            "INSERT INTO t VALUES (2001, 'k1001', 0, 'dup overlay')",
        ] {
            assert!(both(sql).starts_with("error sql.unique"), "{sql}");
        }
    });
    assert_eq!(
        installed_sequence(&engine),
        Some(captured),
        "checkpoint base was discarded because the table changed"
    );
    assert!(
        overlay_rows(&engine) <= 8,
        "overlay kept rows the base covers"
    );
    let after_install = engine.state.read().retained_bytes();
    assert!(
        after_install < before_checkpoint / 4,
        "retained {after_install} of {before_checkpoint} after install"
    );
    assert_eq!(fingerprint(&engine), fingerprint(&twin));
    assert_eq!(
        plan(&engine, "SELECT id FROM t WHERE v = 9"),
        plan(&twin, "SELECT id FROM t WHERE v = 9")
    );
    // Snapshots taken before and during the checkpoint still see their data.
    assert_eq!(
        interactive_fingerprint(&engine, &older.handle),
        before[..12]
    );
    let middle = middle.unwrap();
    assert_eq!(
        interactive_fingerprint(&engine, &middle.handle),
        middle_view
    );
    engine
        .rollback_interactive(&older.handle, &context())
        .unwrap();
    engine
        .rollback_interactive(&middle.handle, &context())
        .unwrap();
    for sql in [
        "INSERT INTO t VALUES (3000, 'k1', 0, 'dup base')",
        "INSERT INTO t VALUES (3001, 'k1001', 0, 'dup overlay')",
        "INSERT INTO t VALUES (3002, 'k5', 0, 'freed by delete')",
        "INSERT INTO t VALUES (3003, 'k3', 0, 'freed by key change')",
        "INSERT INTO t VALUES (3004, 'k3b', 0, 'moved key')",
        "UPDATE t SET v = 7 WHERE id = 1001",
        "DELETE FROM t WHERE id = 3",
    ] {
        both(sql);
    }
    let expected = fingerprint(&twin);
    assert_eq!(fingerprint(&engine), expected);
    drop(engine);
    let reopened = open(directory.path());
    assert_eq!(fingerprint(&reopened), expected, "restart from base + WAL");
}

/// xorshift64*: deterministic without a dev-dependency.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % bound
    }
}

fn random_statement(random: &mut Random) -> String {
    let id = random.below(60) + 1;
    let k = random.below(80);
    let v = random.below(10);
    match random.below(6) {
        0 | 1 => format!(
            "INSERT INTO t VALUES ({id}, 'k{k}', {v}, 'n{}')",
            random.below(4)
        ),
        2 => format!("UPDATE t SET v = {v} WHERE id = {id}"),
        3 => format!("UPDATE t SET k = 'k{k}' WHERE id = {id}"),
        4 => format!("DELETE FROM t WHERE id = {id}"),
        _ => format!("UPDATE t SET note = 'u{v}' WHERE v = {}", random.below(10)),
    }
}

#[test]
fn random_histories_match_a_run_without_checkpoints() {
    let started = Instant::now();
    for seed in [0x9e37_79b9_7f4a_7c15_u64, 7, 1_234_567] {
        let directory = tempfile::tempdir().unwrap();
        let twin_directory = tempfile::tempdir().unwrap();
        let engine = open(directory.path());
        let twin = open(twin_directory.path());
        let mut random = Random(seed);
        let step = |random: &mut Random| {
            let sql = random_statement(random);
            assert_eq!(run(&engine, &sql), run(&twin, &sql), "seed {seed}: {sql}");
        };
        assert_eq!(run(&engine, SCHEMA), run(&twin, SCHEMA));
        run(&engine, "CREATE INDEX t_v ON t (v)");
        run(&twin, "CREATE INDEX t_v ON t (v)");
        for _ in 0..6 {
            for _ in 0..random.below(25) {
                step(&mut random);
            }
            let during = random.below(25);
            let captured = with_paused_checkpoint(directory.path(), &engine, || {
                for _ in 0..during {
                    step(&mut random);
                }
            });
            assert_eq!(installed_sequence(&engine), Some(captured), "seed {seed}");
            assert_eq!(fingerprint(&engine), fingerprint(&twin), "seed {seed}");
        }
        for _ in 0..20 {
            step(&mut random);
        }
        let expected = fingerprint(&twin);
        assert_eq!(fingerprint(&engine), expected, "seed {seed}");
        drop(engine);
        assert_eq!(
            fingerprint(&open(directory.path())),
            expected,
            "seed {seed}: restart"
        );
    }
    assert!(started.elapsed() < Duration::from_secs(600));
}

/// Writers keep committing while background checkpoints run: a load several
/// times the pool commits with few retries, never exhausts the pool, and is
/// fully durable.
#[test]
fn sustained_writes_with_background_checkpoints_stay_within_the_pool() {
    let directory = tempfile::tempdir().unwrap();
    let capacity = 16 * 1024 * 1024;
    let (rows, retries, peak) = memory::with_pool(capacity, |pool| {
        let engine = open(directory.path());
        engine.enable_background_checkpoints(Arc::new(()));
        run(
            &engine,
            "CREATE TABLE items (id BIGINT PRIMARY KEY, body TEXT)",
        );
        let mut retries = 0;
        let mut peak = 0;
        let mut next = 0;
        for _ in 0..48 {
            let values = (next..next + 384)
                .map(|id| format!("({id},'{}')", "x".repeat(512)))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!("INSERT INTO items VALUES {values}");
            loop {
                match engine.execute(statement(&sql)) {
                    Ok(_) => break,
                    Err(error) if error.detail().retryable && retries < 200 => {
                        retries += 1;
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => panic!("batch at {next} after {retries} retries: {error}"),
                }
                peak = peak.max(pool.used());
            }
            peak = peak.max(pool.used());
            next += 384;
        }
        assert!(engine.cancel_and_drain_checkpoint(Instant::now() + Duration::from_secs(30)));
        assert!(
            engine.state.read().tables["items"]
                .rows
                .installed_sequence()
                .is_some(),
            "no checkpoint installed under load"
        );
        (next, retries, peak)
    });
    println!("{rows} rows, {retries} retries, peak retained {peak} of {capacity}");
    assert!(peak <= capacity);
    assert!(retries <= 10, "{retries} retries");
    assert_eq!(
        run(&open(directory.path()), "SELECT COUNT(*) FROM items"),
        format!("{:?}", vec![vec![RelationalValue::Integer(rows)]])
    );
}
