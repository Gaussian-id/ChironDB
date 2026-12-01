//! Machine-readable SQL error classes: the errors the engine
//! really produces carry their code, SQLSTATE and constraint, and the message
//! text is unchanged.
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

fn fail(engine: &RelationalEngine, sql: &str) -> GaussError {
    match engine.execute(request(sql)) {
        Ok(_) => panic!("{sql} must fail"),
        Err(error) => error,
    }
}

#[test]
fn integrity_violations_are_structured_with_constraint_names() {
    let (_directory, engine) = open();
    run(
        &engine,
        "CREATE TABLE parent (id INTEGER PRIMARY KEY, name TEXT, CONSTRAINT parent_name_key UNIQUE (name))",
    );
    run(
        &engine,
        "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL, qty INTEGER, \
         CONSTRAINT child_parent_fkey FOREIGN KEY (parent_id) REFERENCES parent (id), \
         CONSTRAINT child_qty_check CHECK (qty >= 0))",
    );
    run(&engine, "INSERT INTO parent VALUES (1, 'a')");
    let cases = [
        (
            "INSERT INTO parent VALUES (2, 'a')",
            "sql.unique_violation",
            "23505",
            Some("parent_name_key"),
            "invalid request: unique constraint parent_name_key violated",
        ),
        (
            "INSERT INTO child VALUES (1, 99, 1)",
            "sql.foreign_key_violation",
            "23503",
            Some("child_parent_fkey"),
            "invalid request: foreign key child_parent_fkey violated",
        ),
        (
            "INSERT INTO child VALUES (1, 1, -1)",
            "sql.check_violation",
            "23514",
            Some("child_qty_check"),
            "invalid request: check constraint child_qty_check violated",
        ),
        (
            "INSERT INTO child (id, qty) VALUES (1, 1)",
            "sql.not_null_violation",
            "23502",
            None,
            "invalid request: column parent_id cannot be NULL",
        ),
    ];
    for (sql, code, sqlstate, constraint, message) in cases {
        let error = fail(&engine, sql);
        assert!(matches!(error, GaussError::Sql(_)), "{sql}: {error:?}");
        assert_eq!(error.to_string(), message, "{sql}");
        let detail = error.detail();
        assert_eq!(detail.code, code, "{sql}");
        assert_eq!(detail.sqlstate, Some(sqlstate), "{sql}");
        assert_eq!(detail.constraint, constraint, "{sql}");
        assert!(!detail.retryable, "{sql}");
        assert_eq!(error.postgres_sqlstate(), sqlstate, "{sql}");
    }
}

/// Each of these was misclassified when the PostgreSQL wire matched message
/// substrings (the old SQLSTATE is in the comment).
#[test]
fn engine_errors_previously_misread_by_text_get_their_own_sqlstate() {
    let (_directory, engine) = open();
    run(&engine, "CREATE TABLE parent (id INTEGER PRIMARY KEY)");
    let cases = [
        // was 23503 foreign_key_violation: a DDL reference to a missing table
        (
            "CREATE TABLE orphan (id INTEGER PRIMARY KEY, p INTEGER REFERENCES missing (id))",
            "sql.undefined_table",
            "42P01",
        ),
        // was 23503 foreign_key_violation: an unsupported clause
        (
            "CREATE TABLE lax (id INTEGER PRIMARY KEY, p INTEGER, \
             FOREIGN KEY (p) REFERENCES parent (id) NOT ENFORCED)",
            "sql.feature_not_supported",
            "0A000",
        ),
        // was 22000 data_exception
        ("SELEC 1", "sql.syntax_error", "42601"),
        // was 22000 data_exception
        ("DROP INDEX missing_idx", "sql.undefined_object", "42704"),
    ];
    for (sql, code, sqlstate) in cases {
        let error = fail(&engine, sql);
        assert_eq!(error.detail().code, code, "{sql}: {error}");
        assert_eq!(error.postgres_sqlstate(), sqlstate, "{sql}: {error}");
    }
}

#[test]
fn engine_budget_and_wait_messages_keep_their_classes() {
    use crate::error::messages;
    // Built exactly as the engine builds them.
    let cases = [
        (
            GaussError::SqlLimitExceeded(format!(
                "{} {} bytes",
                messages::SQL_OPERATOR_MEMORY_PREFIX,
                1024
            )),
            "sql.resource_exhausted.operator_memory",
            "53200",
            false,
        ),
        (
            sql_overloaded(),
            "sql.resource_exhausted.memory_pressure",
            "53200",
            true,
        ),
        (
            GaussError::ResourceExhausted(messages::CHECKPOINT_MEMORY_PRESSURE.into()),
            "sql.resource_exhausted.memory_pressure",
            "53200",
            true,
        ),
        (
            enforce_serialized_limit(&"x".repeat(64), 8, messages::SQL_WRITE_SET_LABEL)
                .unwrap_err(),
            "sql.resource_exhausted.write_set",
            "53200",
            false,
        ),
        // was 53200 out_of_memory: a lock wait timed out
        (
            GaussError::ResourceExhausted(format!("{} 5000 ms", messages::INTENT_WAIT_PREFIX)),
            "sql.lock_timeout",
            "55P03",
            true,
        ),
        // was 23505 unique_violation: the definition, not a row, is wrong
        (
            invalid("unique constraint requires at least one column"),
            "request.invalid",
            "22000",
            false,
        ),
    ];
    for (error, code, sqlstate, retryable) in cases {
        let detail = error.detail();
        assert_eq!(detail.code, code, "{error}");
        assert_eq!(error.postgres_sqlstate(), sqlstate, "{error}");
        assert_eq!(detail.retryable, retryable, "{error}");
    }
}
