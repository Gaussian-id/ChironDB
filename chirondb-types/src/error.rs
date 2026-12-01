use thiserror::Error;

use crate::graph::GraphError;

pub type Result<T> = std::result::Result<T, GaussError>;

#[derive(Debug, Error)]
pub enum GaussError {
    #[error(transparent)]
    Security(#[from] crate::security::SecurityError),
    #[error(transparent)]
    Graph(#[from] GraphError),
    #[error("collection already exists: {0}")]
    CollectionExists(String),
    #[error("collection not found: {0}")]
    CollectionNotFound(String),
    #[error("point not found: {0}")]
    PointNotFound(String),
    #[error("duplicate key")]
    DuplicateKey,
    #[error("expected vector dimension {expected}, got {actual}")]
    DimensionMismatch { expected: usize, actual: usize },
    #[error("invalid collection name: {0}")]
    InvalidCollectionName(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// A SQL integrity or concurrency failure the engine can name exactly.
    /// It renders the same `invalid request: …` text as before; transports
    /// read [`GaussError::detail`] instead of the text.
    #[error("invalid request: {}", .0.message)]
    Sql(SqlError),
    #[error("SQL row precondition failed: expected {expected}, affected {actual}")]
    SqlRowPreconditionFailed { expected: u64, actual: u64 },
    #[error("resource exhausted: {0}")]
    ResourceExhausted(String),
    /// Deterministic SQL request, result or operator limit. Retrying unchanged
    /// input cannot succeed; transports retain their existing resource code.
    #[error("resource exhausted: {0}")]
    SqlLimitExceeded(String),
    #[error("audit unavailable: {0}")]
    AuditUnavailable(String),
    #[error("data directory is already locked: {path}; owner metadata: {owner:?}")]
    DataDirLocked { path: String, owner: Option<String> },
    #[error("wal corruption in {path}: {message}")]
    WalCorruption { path: String, message: String },
    #[error("wal unavailable: {0}")]
    WalUnavailable(String),
    #[error("transaction outcome is unknown: {transaction_id}")]
    CommitOutcomeUnknown { transaction_id: String },
    #[error("transaction rejected; key remains consumed: {transaction_id}")]
    CommitRejected { transaction_id: String },
    #[error("segment corruption in {path}: {message}")]
    SegmentCorruption { path: String, message: String },
    #[error(transparent)]
    Io(std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl From<std::io::Error> for GaussError {
    fn from(error: std::io::Error) -> Self {
        // Read adapters can carry an engine error through the std::io boundary.
        // Preserve its classification and receipt identity without matching text.
        match error.downcast::<Self>() {
            Ok(error) => error,
            Err(error) => Self::Io(error),
        }
    }
}

/// What kind of SQL failure a [`SqlError`] reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqlErrorKind {
    UniqueViolation,
    ForeignKeyViolation,
    /// A `RESTRICT` foreign key refused a change to the referenced row.
    RestrictViolation,
    NotNullViolation,
    CheckViolation,
    /// The transaction's snapshot went stale before commit; retry it.
    SerializationFailure,
}

impl SqlErrorKind {
    pub const fn code(self) -> &'static str {
        match self {
            Self::UniqueViolation => "sql.unique_violation",
            Self::ForeignKeyViolation => "sql.foreign_key_violation",
            Self::RestrictViolation => "sql.restrict_violation",
            Self::NotNullViolation => "sql.not_null_violation",
            Self::CheckViolation => "sql.check_violation",
            Self::SerializationFailure => "sql.serialization_failure",
        }
    }

    pub const fn sqlstate(self) -> &'static str {
        match self {
            Self::UniqueViolation => "23505",
            Self::ForeignKeyViolation => "23503",
            Self::RestrictViolation => "23001",
            Self::NotNullViolation => "23502",
            Self::CheckViolation => "23514",
            Self::SerializationFailure => "40001",
        }
    }
}

/// A SQL failure with its kind and, when the engine knows it, the constraint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlError {
    pub kind: SqlErrorKind,
    pub constraint: Option<String>,
    pub message: String,
}

impl SqlError {
    pub fn new(kind: SqlErrorKind, constraint: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            kind,
            constraint: constraint.map(str::to_string),
            message: message.into(),
        }
    }
}

impl From<SqlError> for GaussError {
    fn from(error: SqlError) -> Self {
        Self::Sql(error)
    }
}

/// Message text shared by the place an error is created and [`GaussError::detail`].
/// These errors have no structured variant yet, so the classification keys on
/// these exact prefixes; keep both sides on the constant.
pub mod messages {
    pub const SQL_MEMORY_BUDGET_EXHAUSTED: &str = "SQL memory budget is exhausted; retry later";
    pub const CHECKPOINT_MEMORY_PRESSURE: &str =
        "relational checkpoint is still relieving memory pressure; retry after checkpoint";
    pub const RELATIONAL_STORAGE_MEMORY_FULL: &str =
        "relational storage memory is full; release readers or retry after maintenance";
    pub const RELATIONAL_RETAINED_MEMORY_FULL: &str =
        "relational retained memory is full; release old transactions or retry after checkpoint";
    pub const SQL_OPERATOR_MEMORY_PREFIX: &str = "SQL operator memory budget exceeds";
    pub const SQL_WRITE_SET_LABEL: &str = "SQL write set";
    pub const REQUEST_BUDGET_PREFIX: &str = "request exceeded budget_ms=";
    pub const INTENT_WAIT_PREFIX: &str = "relational intent wait exceeded";
    pub const DEADLINE_EXCEEDED: &str = "maintenance deadline exceeded";
    pub const QUERY_CANCELED: &str = "query canceled";
    pub const SHUTTING_DOWN_PREFIX: &str = "server is shutting down";
}

/// The machine-readable classification of an error, shared by every transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorDetail<'a> {
    /// Stable dotted code, e.g. `sql.unique_violation`.
    pub code: &'static str,
    /// PostgreSQL SQLSTATE, only for SQL errors.
    pub sqlstate: Option<&'static str>,
    /// The violated constraint, when the engine knows it.
    pub constraint: Option<&'a str>,
    /// Whether the same request can succeed if sent again later.
    pub retryable: bool,
}

impl ErrorDetail<'static> {
    /// The answer for every request while the database is still opening.
    pub const SERVER_STARTING: Self = Self::of("server.starting", true);

    const fn of(code: &'static str, retryable: bool) -> Self {
        Self {
            code,
            sqlstate: None,
            constraint: None,
            retryable,
        }
    }

    const fn sql(code: &'static str, sqlstate: &'static str, retryable: bool) -> Self {
        Self {
            code,
            sqlstate: Some(sqlstate),
            constraint: None,
            retryable,
        }
    }
}

impl GaussError {
    /// The one mapping from an error to its code, SQLSTATE, constraint and
    /// retryability. Transports must use this instead of reading the message.
    pub fn detail(&self) -> ErrorDetail<'_> {
        use crate::graph::GraphErrorCode;
        use crate::security::SecurityError;
        use messages::*;
        match self {
            Self::Security(error) => ErrorDetail::of(
                error.code(),
                matches!(
                    error,
                    SecurityError::Unavailable
                        | SecurityError::BudgetExceeded
                        | SecurityError::Conflict
                ),
            ),
            Self::Graph(error) => ErrorDetail::of(
                error.code.as_str(),
                error.retry_after_ms.is_some()
                    || matches!(
                        error.code,
                        GraphErrorCode::Overloaded
                            | GraphErrorCode::Cancelled
                            | GraphErrorCode::SloUnavailable
                    ),
            ),
            Self::CollectionExists(_) => ErrorDetail::of("collection.already_exists", false),
            Self::CollectionNotFound(_) => ErrorDetail::of("collection.not_found", false),
            Self::PointNotFound(_) => ErrorDetail::of("point.not_found", false),
            Self::DuplicateKey => ErrorDetail::of("request.duplicate_key", false),
            Self::DimensionMismatch { .. } => ErrorDetail::of("vector.dimension_mismatch", false),
            Self::InvalidCollectionName(_) => ErrorDetail::of("collection.invalid_name", false),
            Self::InvalidRequest(message) => invalid_request_detail(message),
            Self::Sql(error) => ErrorDetail {
                code: error.kind.code(),
                sqlstate: Some(error.kind.sqlstate()),
                constraint: error.constraint.as_deref(),
                retryable: error.kind == SqlErrorKind::SerializationFailure,
            },
            Self::SqlRowPreconditionFailed { .. } => {
                ErrorDetail::of("sql.row_precondition_failed", false)
            }
            Self::ResourceExhausted(message) => {
                if [
                    SQL_MEMORY_BUDGET_EXHAUSTED,
                    CHECKPOINT_MEMORY_PRESSURE,
                    RELATIONAL_STORAGE_MEMORY_FULL,
                    RELATIONAL_RETAINED_MEMORY_FULL,
                ]
                .contains(&message.as_str())
                {
                    ErrorDetail::sql("sql.resource_exhausted.memory_pressure", "53200", true)
                } else if message.starts_with(INTENT_WAIT_PREFIX) {
                    ErrorDetail::sql("sql.lock_timeout", "55P03", true)
                } else if message == DEADLINE_EXCEEDED {
                    ErrorDetail::of("request.timeout", true)
                } else {
                    ErrorDetail::of("resource.exhausted", false)
                }
            }
            Self::SqlLimitExceeded(message) => {
                if message.starts_with(REQUEST_BUDGET_PREFIX) {
                    // The caller's own `budget_ms` ran out: a timeout.
                    ErrorDetail::sql("request.budget_exceeded", "57014", true)
                } else if message.starts_with(SQL_OPERATOR_MEMORY_PREFIX) {
                    ErrorDetail::sql("sql.resource_exhausted.operator_memory", "53200", false)
                } else if message.starts_with(SQL_WRITE_SET_LABEL) {
                    ErrorDetail::sql("sql.resource_exhausted.write_set", "53200", false)
                } else {
                    ErrorDetail::sql("sql.limit_exceeded", "53200", false)
                }
            }
            Self::AuditUnavailable(_) => ErrorDetail::of("audit.unavailable", false),
            Self::DataDirLocked { .. } => ErrorDetail::of("storage.data_dir_locked", false),
            Self::WalCorruption { .. } => ErrorDetail::of("storage.wal_corruption", false),
            Self::WalUnavailable(message) if message.starts_with(SHUTTING_DOWN_PREFIX) => {
                ErrorDetail::of("server.shutting_down", true)
            }
            Self::WalUnavailable(_) => ErrorDetail::of("storage.wal_unavailable", false),
            Self::CommitOutcomeUnknown { .. } => {
                ErrorDetail::of("transaction.outcome_unknown", false)
            }
            Self::CommitRejected { .. } => ErrorDetail::of("transaction.rejected", false),
            Self::SegmentCorruption { .. } => ErrorDetail::of("storage.segment_corruption", false),
            Self::Io(_) => ErrorDetail::of("internal.io", false),
            Self::Json(_) => ErrorDetail::of("internal.json", false),
        }
    }

    /// The SQLSTATE a PostgreSQL client receives: the SQL error's own state,
    /// else the closest PostgreSQL class for the engine failure.
    pub fn postgres_sqlstate(&self) -> &'static str {
        use crate::security::SecurityError;
        if let Some(sqlstate) = self.detail().sqlstate {
            return sqlstate;
        }
        match self {
            Self::DuplicateKey => "23505",
            Self::InvalidRequest(message) if message == messages::QUERY_CANCELED => "57014",
            Self::ResourceExhausted(message) if message == messages::DEADLINE_EXCEEDED => "57014",
            Self::ResourceExhausted(_) => "53200",
            Self::CommitOutcomeUnknown { .. } => "40003",
            Self::CommitRejected { .. } => "40000",
            Self::WalUnavailable(message)
                if message.starts_with(messages::SHUTTING_DOWN_PREFIX) =>
            {
                "57P03"
            }
            Self::AuditUnavailable(_) | Self::WalUnavailable(_) | Self::WalCorruption { .. } => {
                "58030"
            }
            Self::Security(SecurityError::Unauthenticated) => "28000",
            Self::Security(SecurityError::Forbidden) => "42501",
            _ => "22000",
        }
    }
}

/// SQL classes that still exist only as `InvalidRequest` text. Each one keys
/// on the exact shape the relational engine writes, never on a substring that
/// a user-chosen identifier could carry.
fn invalid_request_detail(message: &str) -> ErrorDetail<'static> {
    let shaped =
        |prefix: &str, suffix: &str| message.starts_with(prefix) && message.ends_with(suffix);
    let (code, sqlstate) = if message == messages::QUERY_CANCELED {
        return ErrorDetail::of("request.canceled", false);
    } else if message.starts_with("unsupported SQL: ") {
        ("sql.feature_not_supported", "0A000")
    } else if message.starts_with("SQL parse error") || message.starts_with("SQL tokenize error") {
        ("sql.syntax_error", "42601")
    } else if shaped("table ", " does not exist")
        || message.starts_with("foreign key references missing table")
        || message == "foreign key references a missing table"
    {
        ("sql.undefined_table", "42P01")
    } else if shaped("column ", " does not exist") || message.starts_with("unknown column ") {
        ("sql.undefined_column", "42703")
    } else if shaped("table ", " already exists") || shaped("index ", " already exists") {
        ("sql.duplicate_table", "42P07")
    } else if shaped("column ", " already exists") {
        ("sql.duplicate_column", "42701")
    } else if shaped("constraint ", " already exists") {
        ("sql.duplicate_object", "42710")
    } else if shaped("constraint ", " does not exist")
        || shaped("unique constraint ", " does not exist")
        || shaped("index ", " does not exist")
    {
        ("sql.undefined_object", "42704")
    } else if shaped("column ", " is used by an index or constraint")
        || shaped("cannot drop ", " depends on it")
    {
        ("sql.dependent_objects_still_exist", "2BP01")
    } else if message == "ON CONFLICT DO UPDATE cannot affect row a second time"
        || message == "scalar subquery returned more than one row"
    {
        ("sql.cardinality_violation", "21000")
    } else {
        return ErrorDetail::of("request.invalid", false);
    };
    ErrorDetail::sql(code, sqlstate, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Read};

    struct RefusedRead(Option<GaussError>);

    impl Read for RefusedRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other(self.0.take().unwrap()))
        }
    }

    #[test]
    fn buffered_reader_preserves_resource_refusal() {
        let mut reader = BufReader::new(RefusedRead(Some(GaussError::ResourceExhausted(
            "range budget".into(),
        ))));
        let error: GaussError = reader.read_exact(&mut [0]).unwrap_err().into();
        assert!(
            matches!(error, GaussError::ResourceExhausted(message) if message == "range budget")
        );
    }

    #[test]
    fn io_adapter_preserves_transaction_reconciliation_identity() {
        let error = GaussError::from(std::io::Error::other(GaussError::CommitOutcomeUnknown {
            transaction_id: "stable-transaction".into(),
        }));
        assert!(
            matches!(error, GaussError::CommitOutcomeUnknown { transaction_id } if transaction_id == "stable-transaction")
        );
    }

    #[test]
    fn ordinary_os_errors_keep_their_original_code_and_kind() {
        let original = std::io::Error::from_raw_os_error(28);
        let kind = original.kind();
        let GaussError::Io(error) = GaussError::from(original) else {
            panic!("OS error must remain an IO error");
        };
        assert_eq!(error.raw_os_error(), Some(28));
        assert_eq!(error.kind(), kind);
    }

    #[test]
    fn matching_error_text_does_not_turn_io_into_resource_refusal() {
        let error = GaussError::from(std::io::Error::other("resource exhausted: range budget"));
        assert!(matches!(error, GaussError::Io(_)));
    }
}
