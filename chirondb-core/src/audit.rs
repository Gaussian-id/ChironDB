use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    GaussError, Result,
    encryption::{self, FileType},
    fs_util::sync_directory,
};

pub(crate) mod binding;
mod checkpoint;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
mod reader;
mod registry;

pub const AUDIT_LOG_FILE: &str = "audit/audit.jsonl";
const ENCRYPTED_AUDIT_PREFIX: &str = "CHIRENC1:";
const AUDIT_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
const AUDIT_QUEUE_CAPACITY: usize = 8192;
const AUDIT_GROUP_COMMIT_MAX: usize = 128;
const AUDIT_GROUP_COMMIT_DELAY: Duration = Duration::from_millis(1);
/// Under [`ReadAck::Grouped`], at most this many appended records may be
/// unsynced before a read acknowledgement waits again. It bounds both the
/// crash-loss window and memory pinned by a slow or stalled audit disk.
pub const AUDIT_GROUPED_UNSYNCED_MAX: u64 = 1024;

/// How a successful read request's audit records, and load-shed denials, are
/// acknowledged before the response is published. Mutations, authentication
/// failures, authorization denials and every other event stay durable before
/// their response in both modes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReadAck {
    /// Wait for the group-commit fsync covering the request's records.
    #[default]
    Durable,
    /// Append in hash-chain order and start the group commit, but publish
    /// without waiting while the writer is healthy and fewer than
    /// [`AUDIT_GROUPED_UNSYNCED_MAX`] records are unsynced. A crash can lose
    /// at most those unsynced read records; the chain still verifies.
    Grouped,
}
/// Relaxed (standard) installations: no request waits for an audit fsync, so
/// the group waits longer and does not compete with commit fsyncs for the
/// device on every request (`F_FULLFSYNC` on macOS flushes the whole drive).
const RELAXED_GROUP_COMMIT_DELAY: Duration = Duration::from_millis(50);
const RELAXED_GROUP_COMMIT_MAX: usize = 4096;

static AUDIT_APPEND_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Serialize)]
struct AuditRecord<'a> {
    schema_version: u8,
    sequence: u64,
    event_id: String,
    timestamp_unix_ms: u128,
    category: &'a str,
    operation: &'a str,
    operation_id: &'a str,
    outcome: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    collection: Option<&'a str>,
    principal_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<&'a str>,
    transport: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
    prev_record_hash: &'a str,
    details: binding::Sanitized<'a>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuditContext {
    pub principal_id: String,
    pub tenant_id: Option<String>,
    pub transport: String,
    pub request_id: Option<String>,
}

pub struct AuditEvent<'a> {
    pub category: &'a str,
    pub operation: &'a str,
    pub outcome: &'a str,
    pub collection: Option<&'a str>,
    pub context: &'a AuditContext,
    pub error_code: Option<&'a str>,
    pub details: Value,
    pub durable: bool,
}

impl AuditContext {
    pub fn embedded() -> Self {
        Self {
            principal_id: "embedded-system".to_string(),
            tenant_id: None,
            transport: "embedded".to_string(),
            request_id: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditIntent {
    category: String,
    operation_id: String,
    operation: String,
    collection: Option<String>,
    context: AuditContext,
}

#[derive(Debug)]
pub struct AuditOperation {
    writer: Arc<AuditWriter>,
    intent: Option<AuditIntent>,
    _slot: AuditSlot,
}

#[derive(Debug)]
struct AuditSlot {
    pending: Arc<AtomicUsize>,
}

/// An appended audit event whose durable acknowledgement can be joined with
/// the next event in the same request. Dropping an unconsumed receipt still
/// waits, including when a request is cancelled before its handler runs.
#[derive(Debug)]
pub struct AuditReceipt {
    writer: Arc<AuditWriter>,
    sequence: u64,
    awaited: bool,
    _slot: AuditSlot,
}

impl AuditReceipt {
    /// Start the durability barrier without waiting on the calling thread.
    /// Read-only work may overlap it, but the owner must still wait (or drop
    /// this receipt) before publishing its response.
    pub fn request_durability(&self) {
        self.writer.urge_group_commit();
    }

    pub fn wait(mut self) -> Result<()> {
        self.awaited = true;
        self.writer.wait_for_sequence(self.sequence)
    }

    /// Acknowledge a successful read's record under the writer's
    /// [`ReadAck`]. `Durable` is exactly [`Self::wait`]. `Grouped` refuses a
    /// failed or closed writer, starts the group commit and returns without
    /// waiting unless the unsynced backlog has reached its cap.
    pub fn acknowledge_read(mut self) -> Result<()> {
        if self.writer.read_ack() == ReadAck::Durable {
            return self.wait();
        }
        self.awaited = true;
        self.writer.acknowledge_grouped(self.sequence)
    }
}

impl Drop for AuditReceipt {
    fn drop(&mut self) {
        if !self.awaited
            && let Err(error) = self.writer.wait_for_sequence(self.sequence)
        {
            tracing::error!(%error, "cancelled request audit acknowledgement failed");
        }
    }
}

impl Drop for AuditSlot {
    fn drop(&mut self) {
        self.pending.fetch_sub(1, Ordering::Release);
    }
}

impl AuditOperation {
    pub fn success(self, details: Value) -> Result<()> {
        self.succeed(details, false)
    }

    /// Success of a mutation whose transaction-journal decision is already
    /// durable. That decision carries the canonical audit projection, which
    /// recovery re-materializes, so a standard installation does not wait for
    /// this record's fsync. See [`AuditWriter::append`].
    pub(crate) fn success_journaled(self, details: Value) -> Result<()> {
        self.succeed(details, true)
    }

    fn succeed(mut self, details: Value, journal_covered: bool) -> Result<()> {
        let intent = self
            .intent
            .as_ref()
            .ok_or_else(|| invalid("audit operation is already complete"))?;
        self.writer
            .finish_with_coverage(intent, "success", None, details, journal_covered)
            .map_err(audit_unavailable)?;
        self.intent = None;
        Ok(())
    }

    pub fn failure(self, error_code: &str) -> Result<()> {
        self.failure_with_details(error_code, Value::Null)
    }

    pub fn failure_with_details(mut self, error_code: &str, details: Value) -> Result<()> {
        let intent = self
            .intent
            .as_ref()
            .ok_or_else(|| invalid("audit operation is already complete"))?;
        self.writer
            .finish(intent, "failure", Some(error_code), details)
            .map_err(audit_unavailable)?;
        self.intent = None;
        Ok(())
    }
}

impl Drop for AuditOperation {
    fn drop(&mut self) {
        let Some(intent) = self.intent.take() else {
            return;
        };
        if let Err(error) =
            self.writer
                .finish(&intent, "failure", Some("operation_aborted"), Value::Null)
        {
            tracing::error!(%error, operation = %intent.operation, "audit outcome write failed");
        }
    }
}

#[derive(Debug)]
pub struct AuditWriter {
    state: Arc<Mutex<WriterState>>,
    commit: Arc<Condvar>,
    pending: Arc<AtomicUsize>,
    group_committer: GroupCommitter,
    closed: AtomicBool,
    grouped_reads: AtomicBool,
    relaxed: Arc<AtomicBool>,
    // Last: registry files and their temporary owners drop before the root lease.
    journal: Option<Arc<crate::transaction_journal::TransactionJournal>>,
}

#[derive(Debug, Default)]
struct GroupCommitSignal {
    pending: bool,
    closed: bool,
}

#[derive(Debug)]
struct GroupCommitter {
    signal: Arc<(Mutex<GroupCommitSignal>, Condvar)>,
    handle: Mutex<Option<JoinHandle<()>>>,
    #[cfg_attr(not(test), allow(dead_code, reason = "test-only idle wake assertion"))]
    wakeups: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct WriterState {
    file: File,
    /// Replaced when a root replacement installs another verified chain and
    /// file. A group fsync of the previous file must not advance the new
    /// chain; the committer holds a clone only for the duration of its sync.
    root_epoch: Arc<()>,
    path: PathBuf,
    sequence: u64,
    previous_hash: String,
    durable_sequence: u64,
    group_pending: usize,
    /// A caller is blocked on durability: commit the group now.
    urgent: bool,
    group_started: Option<Instant>,
    writer_error: Option<String>,
    preappend_unavailable: bool,
    registry: registry::Registry,
}

impl AuditWriter {
    /// Operator policy for read acknowledgements; see [`ReadAck`].
    pub fn set_read_ack(&self, ack: ReadAck) {
        self.grouped_reads
            .store(ack == ReadAck::Grouped, Ordering::Release);
    }

    /// Protected installations (not relaxed) always acknowledge durably.
    pub fn read_ack(&self) -> ReadAck {
        if self.grouped_reads.load(Ordering::Acquire) && self.relaxed.load(Ordering::Acquire) {
            ReadAck::Grouped
        } else {
            ReadAck::Durable
        }
    }

    fn acknowledge_grouped(&self, sequence: u64) -> Result<()> {
        let backlog = {
            let state = self
                .state
                .lock()
                .map_err(|_| invalid("audit writer lock poisoned"))?;
            if self.closed.load(Ordering::Acquire) {
                return Err(GaussError::AuditUnavailable(
                    "audit writer is shutting down".to_string(),
                ));
            }
            // Fail closed: once any group sync failed, no read is answered.
            if let Some(error) = state.writer_error.as_deref() {
                return Err(audit_unavailable(invalid(error.to_string())));
            }
            if state.durable_sequence >= sequence {
                return Ok(());
            }
            state.sequence.saturating_sub(state.durable_sequence)
        };
        self.finish_grouped_ack(sequence, backlog)
    }

    /// The part of a grouped acknowledgement after the writer lock: wake the
    /// committer and apply backpressure once too many reads are unsynced.
    fn finish_grouped_ack(&self, sequence: u64, backlog: u64) -> Result<()> {
        self.wake_group_committer();
        if backlog >= AUDIT_GROUPED_UNSYNCED_MAX {
            metrics::counter!("chirondb_audit_grouped_read_backpressure_total").increment(1);
            return self.wait_for_sequence(sequence);
        }
        metrics::counter!("chirondb_audit_grouped_read_acks_total").increment(1);
        Ok(())
    }

    /// Append/fsync/rotation failures latch until verified recovery; a failed
    /// pre-append preparation clears only after another append succeeds.
    /// Probes inspect this state without attempting an audited operation.
    pub(crate) fn is_available(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self
                .state
                .lock()
                .is_ok_and(|state| state.writer_error.is_none() && !state.preappend_unavailable)
    }

    pub fn open(root: impl AsRef<Path>) -> Result<Arc<Self>> {
        Self::open_inner(root.as_ref(), None)
    }

    pub(crate) fn open_with_journal(
        root: &Path,
        journal: Arc<crate::transaction_journal::TransactionJournal>,
    ) -> Result<Arc<Self>> {
        Self::open_inner(root, Some(journal))
    }

    fn open_inner(
        root: &Path,
        journal: Option<Arc<crate::transaction_journal::TransactionJournal>>,
    ) -> Result<Arc<Self>> {
        if journal.is_some() {
            // The journal retains the exclusive installation lease. Standalone
            // public audit writers never delete another live writer's cache.
            let mut memory = crate::relational::wal_decode::MetadataCharge::default();
            memory.prepare(root.as_os_str().len() as u64 * 2 + 1024)?;
            let path = audit_log_path(root);
            let directory = path.parent().expect("audit directory");
            match fs::symlink_metadata(directory) {
                Ok(metadata) if !metadata.file_type().is_dir() => {
                    return Err(invalid("audit directory is not a regular directory"));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            crate::relational::disk_map::DiskMap::cleanup_interrupted(directory)?;
        }
        repair_active_tail(root)?;
        let path = audit_log_path(root);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let (registry, previous_hash, sequence) =
            registry::Registry::recover(root, journal.as_deref())?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)?;
        sync_recovered_audit(&file, &path)?;
        let state = Arc::new(Mutex::new(WriterState {
            file,
            root_epoch: Arc::new(()),
            path,
            sequence,
            previous_hash,
            durable_sequence: sequence,
            group_pending: 0,
            urgent: false,
            group_started: None,
            writer_error: None,
            preappend_unavailable: false,
            registry,
        }));
        let commit = Arc::new(Condvar::new());
        let signal = Arc::new((Mutex::new(GroupCommitSignal::default()), Condvar::new()));
        let wakeups = Arc::new(AtomicUsize::new(0));
        let relaxed = Arc::new(AtomicBool::new(false));
        let handle = spawn_group_committer(
            Arc::downgrade(&state),
            Arc::downgrade(&commit),
            Arc::clone(&signal),
            Arc::clone(&wakeups),
            Arc::clone(&relaxed),
        );
        let writer = Arc::new(Self {
            state,
            commit,
            pending: Arc::new(AtomicUsize::new(0)),
            group_committer: GroupCommitter {
                signal,
                handle: Mutex::new(Some(handle)),
                wakeups,
            },
            closed: AtomicBool::new(false),
            grouped_reads: AtomicBool::new(false),
            relaxed,
            journal,
        });
        writer.recover_interrupted(root)?;
        Ok(writer)
    }

    /// Someone will wait for the current group: skip the relaxed window.
    fn urge_group_commit(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.urgent = true;
        }
        self.commit.notify_all();
        self.wake_group_committer();
    }

    fn wake_group_committer(&self) {
        let (lock, ready) = &*self.group_committer.signal;
        let mut signal = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        signal.pending = true;
        ready.notify_one();
    }

    #[cfg(test)]
    fn group_committer_wakeups(&self) -> usize {
        self.group_committer.wakeups.load(Ordering::Acquire)
    }

    pub(crate) fn flush_and_shutdown(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("audit writer lock poisoned"))?;
        let flush = if state.group_pending > 0 {
            state.file.sync_all()
        } else {
            Ok(())
        };
        if flush.is_ok() {
            state.durable_sequence = state.sequence;
            state.group_pending = 0;
            state.group_started = None;
        } else {
            state.writer_error = Some("audit synchronization failed during shutdown".to_string());
        }
        let writer_error = state.writer_error.clone();
        self.commit.notify_all();
        drop(state);
        self.stop_group_committer();
        if let Some(error) = writer_error {
            Err(GaussError::AuditUnavailable(error))
        } else {
            flush?;
            // This cache is optional. A failed publication leaves the durable
            // audit log authoritative and normal full recovery available.
            if let Err(error) = self.checkpoint_recovery() {
                metrics::counter!("chirondb_audit_checkpoint_failures_total").increment(1);
                tracing::warn!(%error, "audit recovery checkpoint was not published");
            }
            Ok(())
        }
    }

    pub(crate) fn checkpoint_recovery(&self) -> Result<()> {
        let Some(journal) = self.journal.as_deref() else {
            return Ok(());
        };
        let binding = journal.audit_checkpoint_binding()?;
        // Read before taking the writer lock (the journal never waits on it
        // while holding its own). Every decision up to this frontier marked
        // its audit projection after that terminal's append, which therefore
        // precedes the boundary published below.
        let projected_through = journal.completed_commit_frontier()?.unwrap_or(0);
        let projected = (
            projected_through,
            journal.committed_decision_at(projected_through)?,
        );
        let mut state = loop {
            crate::relational::check_sql_cancelled()?;
            match self.state.try_lock() {
                // Publication flushes and pins the disk map: never overlap a
                // registry flush running outside the lock.
                Ok(state) if !state.registry.flush_running() => break state,
                Ok(state) => {
                    drop(state);
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(invalid("audit writer lock poisoned"));
                }
            }
        };
        if let Some(error) = &state.writer_error {
            return Err(GaussError::AuditUnavailable(error.clone()));
        }
        state.file.sync_all()?;
        state.durable_sequence = state.sequence;
        state.group_pending = 0;
        state.group_started = None;
        self.commit.notify_all();
        let WriterState {
            path,
            sequence,
            previous_hash,
            registry,
            ..
        } = &mut *state;
        let root = path
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| invalid("audit root missing"))?;
        checkpoint::publish(registry, root, binding, *sequence, previous_hash, projected)
    }

    pub(crate) fn with_frozen_frontier<T>(
        &self,
        deadline: Instant,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let mut state = loop {
            match self.state.try_lock() {
                // A frozen frontier also excludes registry disk writes.
                Ok(state) if !state.registry.flush_running() => break state,
                Ok(state) => {
                    drop(state);
                    if Instant::now() >= deadline {
                        return Err(invalid("audit frontier deadline exceeded"));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(invalid("audit writer lock poisoned"));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(invalid("audit frontier deadline exceeded"));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        };
        if let Some(error) = &state.writer_error {
            return Err(GaussError::AuditUnavailable(error.clone()));
        }
        state.file.sync_all()?;
        state.durable_sequence = state.sequence;
        state.group_pending = 0;
        state.group_started = None;
        self.commit.notify_all();
        operation()
    }

    fn stop_group_committer(&self) {
        let (lock, ready) = &*self.group_committer.signal;
        {
            let mut signal = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            signal.closed = true;
            ready.notify_all();
        }
        if let Some(handle) = self
            .group_committer
            .handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }

    /// Rebind the active audit file after a legacy root-directory restore.
    /// The restore already copied the durable live audit chain, including the
    /// in-flight restore intent, into the installed root. Do not run orphan
    /// intent recovery here because this operation will append its success
    /// outcome immediately after the swap.
    pub(crate) fn reload_after_root_swap(&self, root: &Path) -> Result<()> {
        repair_active_tail(root)?;
        let path = audit_log_path(root);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let (registry, previous_hash, sequence) =
            registry::Registry::recover(root, self.journal.as_deref())?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)?;
        sync_recovered_audit(&file, &path)?;
        // A running registry flush belongs to the registry replaced here.
        let mut state = self.idle_registry()?;
        if self.closed.load(Ordering::Acquire) {
            return Err(GaussError::AuditUnavailable(
                "audit writer is shutting down".to_string(),
            ));
        }
        *state = WriterState {
            file,
            root_epoch: Arc::new(()),
            path,
            sequence,
            previous_hash,
            durable_sequence: sequence,
            group_pending: 0,
            urgent: false,
            group_started: None,
            writer_error: None,
            preappend_unavailable: false,
            registry,
        };
        self.commit.notify_all();
        Ok(())
    }

    pub fn begin(
        &self,
        operation: impl Into<String>,
        collection: Option<&str>,
        context: AuditContext,
    ) -> Result<AuditIntent> {
        self.begin_in_category("mutation", operation, collection, context)
    }

    pub fn begin_in_category(
        &self,
        category: impl Into<String>,
        operation: impl Into<String>,
        collection: Option<&str>,
        context: AuditContext,
    ) -> Result<AuditIntent> {
        self.begin_with_details(category, operation, collection, context, Value::Null)
    }

    fn begin_with_details(
        &self,
        category: impl Into<String>,
        operation: impl Into<String>,
        collection: Option<&str>,
        context: AuditContext,
        details: Value,
    ) -> Result<AuditIntent> {
        let intent = AuditIntent {
            category: category.into(),
            operation_id: uuid::Uuid::new_v4().to_string(),
            operation: operation.into(),
            collection: collection.map(str::to_string),
            context,
        };
        self.append(
            &intent.category,
            &intent.operation,
            &intent.operation_id,
            "intent",
            intent.collection.as_deref(),
            &intent.context,
            None,
            details,
            true,
            false,
        )?;
        Ok(intent)
    }

    pub fn operation(
        self: &Arc<Self>,
        operation: impl Into<String>,
        collection: Option<&str>,
        context: AuditContext,
    ) -> Result<AuditOperation> {
        self.operation_in_category("mutation", operation, collection, context)
    }

    pub fn operation_in_category(
        self: &Arc<Self>,
        category: impl Into<String>,
        operation: impl Into<String>,
        collection: Option<&str>,
        context: AuditContext,
    ) -> Result<AuditOperation> {
        self.operation_with_details(category, operation, collection, context, Value::Null)
    }

    pub fn operation_with_details(
        self: &Arc<Self>,
        category: impl Into<String>,
        operation: impl Into<String>,
        collection: Option<&str>,
        context: AuditContext,
        details: Value,
    ) -> Result<AuditOperation> {
        let slot = self.reserve_slot()?;
        let intent = self.begin_with_details(category, operation, collection, context, details)?;
        Ok(AuditOperation {
            writer: self.clone(),
            intent: Some(intent),
            _slot: slot,
        })
    }

    pub fn finish(
        &self,
        intent: &AuditIntent,
        outcome: &str,
        error_code: Option<&str>,
        details: Value,
    ) -> Result<()> {
        self.finish_with_coverage(intent, outcome, error_code, details, false)
    }

    fn finish_with_coverage(
        &self,
        intent: &AuditIntent,
        outcome: &str,
        error_code: Option<&str>,
        details: Value,
        journal_covered: bool,
    ) -> Result<()> {
        self.append(
            &intent.category,
            &intent.operation,
            &intent.operation_id,
            outcome,
            intent.collection.as_deref(),
            &intent.context,
            error_code,
            details,
            true,
            journal_covered,
        )
    }

    /// Materialize the audit projection of a canonical transaction exactly
    /// once. Recovery can safely call this again after a crash between the
    /// audit fsync and the journal's projection marker.
    pub fn project_committed_transaction(
        &self,
        transaction_id: crate::transaction_journal::TransactionId,
        audit: &crate::transaction_journal::TransactionAudit,
    ) -> Result<()> {
        self.project_committed_transaction_with(transaction_id, audit, true)
    }

    /// Append the projection without waiting for its fsync. The caller must
    /// defer the journal's audit marker until [`Self::sync_appended`].
    pub(crate) fn project_committed_transaction_deferred(
        &self,
        transaction_id: crate::transaction_journal::TransactionId,
        audit: &crate::transaction_journal::TransactionAudit,
    ) -> Result<()> {
        self.project_committed_transaction_with(transaction_id, audit, false)
    }

    /// Standard installations use the relaxed group window and the policy in
    /// [`Self::append`]: only successful access events (under
    /// [`ReadAck::Grouped`]) and journal-covered mutation records skip the
    /// wait. Protected installations stay blocking.
    pub(crate) fn set_relaxed(&self, relaxed: bool) {
        self.relaxed.store(relaxed, Ordering::Release);
    }

    /// Wait until every record appended so far is durable.
    pub(crate) fn sync_appended(&self) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("audit writer lock poisoned"))?;
        let frontier = state.sequence;
        if state.durable_sequence < frontier && state.writer_error.is_none() {
            if state.group_pending == 0 {
                state.group_pending = 1;
                state.group_started = Some(Instant::now());
            }
            state.urgent = true;
            self.commit.notify_all();
            self.wake_group_committer();
        }
        while state.durable_sequence < frontier && state.writer_error.is_none() {
            state = self
                .commit
                .wait(state)
                .map_err(|_| invalid("audit group commit lock poisoned"))?;
        }
        if let Some(error) = state.writer_error.as_deref() {
            return Err(audit_unavailable(invalid(error.to_string())));
        }
        Ok(())
    }

    fn project_committed_transaction_with(
        &self,
        transaction_id: crate::transaction_journal::TransactionId,
        audit: &crate::transaction_journal::TransactionAudit,
        durable: bool,
    ) -> Result<()> {
        let mut id = [0; 36];
        let operation_id = transaction_id.encode_hyphenated(&mut id);
        let digest = binding::expected(audit)?;
        if let Some(journal) = self
            .journal
            .as_deref()
            .map(|journal| journal.storage_projection_authority())
            .transpose()?
            .flatten()
        {
            journal.validate_audit_projection(transaction_id, digest)?;
        }
        let mut memory = crate::relational::wal_decode::MetadataCharge::default();
        memory.prepare(
            audit.principal_id.len() as u64
                + audit.tenant_id.as_ref().map_or(0, |id| id.len() as u64)
                + audit.transport.len() as u64
                + audit.request_id.as_ref().map_or(0, |id| id.len() as u64)
                + 512,
        )?;
        self.append_inner(
            &audit.category,
            &audit.operation,
            operation_id,
            "success",
            audit.collection.as_deref(),
            &audit.context(),
            None,
            &audit.details,
            durable,
            true,
            durable,
        )
        .map(|_| ())
    }

    /// The recovered hash chain was synchronized before these IDs were
    /// installed. If a live group is not yet durable, use the normal append
    /// path so duplicate detection waits for synchronization.
    /// Journal commit frontier whose audit terminals the verified recovery
    /// checkpoint holds (0 without one). Projection recovery need not look
    /// each of those terminals up again.
    pub(crate) fn recovered_projected_through(&self) -> Result<u64> {
        Ok(self
            .state
            .lock()
            .map_err(|_| invalid("audit writer lock poisoned"))?
            .registry
            .projected_through)
    }

    pub(crate) fn has_durable_transaction_projection(
        &self,
        transaction_id: crate::transaction_journal::TransactionId,
    ) -> Result<bool> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("audit writer lock poisoned"))?;
        let mut id = [0; 36];
        let id = transaction_id.encode_hyphenated(&mut id);
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(GaussError::AuditUnavailable(
                    "audit writer is shutting down".into(),
                ));
            }
            if let Some(error) = &state.writer_error {
                return Err(GaussError::AuditUnavailable(error.clone()));
            }
            let found = if state.registry.memory_terminal(id)?.is_some() {
                true
            } else if state.registry.flush_running() {
                state = self
                    .commit
                    .wait(state)
                    .map_err(|_| invalid("audit group commit lock poisoned"))?;
                continue;
            } else {
                state.registry.terminal(id)?.is_some()
            };
            return Ok(state.durable_sequence == state.sequence && found);
        }
    }

    /// The writer lock with no registry flush running, so the disk map is
    /// present and every registry entry is visible to disk lookups.
    fn idle_registry(&self) -> Result<std::sync::MutexGuard<'_, WriterState>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("audit writer lock poisoned"))?;
        while state.registry.flush_running() {
            state = self
                .commit
                .wait(state)
                .map_err(|_| invalid("audit group commit lock poisoned"))?;
        }
        Ok(state)
    }

    /// Write full registry deltas to disk on the appending thread after it
    /// released the writer lock; appends continue into the next delta. A
    /// failure keeps the batch in memory (still visible to lookups) and makes
    /// the next append retry it before writing any audit bytes, as before.
    fn run_registry_flush(&self, mut flush: registry::Flush) {
        loop {
            let (result, panicked) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| flush.run())) {
                    Ok(result) => (result, false),
                    Err(_) => (Err(invalid("audit registry flush panicked")), true),
                };
            let Ok(mut state) = self.state.lock() else {
                // Poisoned: every waiter and later append already fails.
                return;
            };
            let finished = state.registry.finish_flush(flush, result);
            let next = match finished {
                Ok(()) => state.registry.start_flush(),
                Err(error) => {
                    metrics::counter!("chirondb_audit_registry_flush_failures_total").increment(1);
                    tracing::warn!(%error, "audit registry flush failed; next append retries it");
                    // Readiness must not hide a disk-full registry flush.
                    state.preappend_unavailable = true;
                    // A panic poisoned the writer lock before this change.
                    if panicked {
                        state.writer_error = Some("audit registry flush failed".into());
                    }
                    None
                }
            };
            self.commit.notify_all();
            drop(state);
            match next {
                Some(next) => flush = next,
                None => return,
            }
        }
    }

    pub fn record(&self, event: AuditEvent<'_>) -> Result<()> {
        let _slot = self.reserve_slot()?;
        let operation_id = uuid::Uuid::new_v4().to_string();
        self.append(
            event.category,
            event.operation,
            &operation_id,
            event.outcome,
            event.collection,
            event.context,
            event.error_code,
            event.details,
            event.durable,
            false,
        )
    }

    /// Preserve append ordering and the existing bounded admission while
    /// allowing a subsequent event to share this event's durability barrier.
    /// Callers must wait before publishing a successful response. The receipt
    /// also waits on drop, so parser errors and cancellation cannot discard it.
    pub fn record_deferred(self: &Arc<Self>, event: AuditEvent<'_>) -> Result<AuditReceipt> {
        let slot = self.reserve_slot()?;
        let operation_id = uuid::Uuid::new_v4().to_string();
        let sequence = self.append_inner(
            event.category,
            event.operation,
            &operation_id,
            event.outcome,
            event.collection,
            event.context,
            event.error_code,
            &event.details,
            event.durable,
            false,
            false,
        )?;
        Ok(AuditReceipt {
            writer: Arc::clone(self),
            sequence,
            awaited: false,
            _slot: slot,
        })
    }

    fn wait_for_sequence(&self, sequence: u64) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("audit writer lock poisoned"))?;
        if state.durable_sequence < sequence && state.writer_error.is_none() {
            state.urgent = true;
            self.commit.notify_all();
            self.wake_group_committer();
        }
        while state.durable_sequence < sequence && state.writer_error.is_none() {
            state = self
                .commit
                .wait(state)
                .map_err(|_| invalid("audit group commit lock poisoned"))?;
        }
        if let Some(error) = state.writer_error.as_deref() {
            return Err(audit_unavailable(invalid(error.to_string())));
        }
        Ok(())
    }

    fn reserve_slot(&self) -> Result<AuditSlot> {
        self.pending
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
                (pending < AUDIT_QUEUE_CAPACITY).then_some(pending + 1)
            })
            .map_err(|_| GaussError::AuditUnavailable("audit queue is full".to_string()))?;
        Ok(AuditSlot {
            pending: Arc::clone(&self.pending),
        })
    }

    /// The single acknowledgement policy for non-projection records.
    ///
    /// Protected installations: `durable` records fsync inline and all
    /// others wait for their group fsync, as before. Standard (relaxed)
    /// installations:
    /// - intent records do not wait: the outcome record that follows them in
    ///   the chain (or the abort record written on drop) decides the wait;
    /// - the success record of a journal-covered mutation does not wait; the
    ///   durable commit decision carries its canonical projection;
    /// - a successful authentication or authorization event
    ///   ([`is_successful_access`], `durable == false`) under
    ///   [`ReadAck::Grouped`] does not wait, bounded by
    ///   [`AUDIT_GROUPED_UNSYNCED_MAX`] and failing closed after a sync error;
    /// - a load-shed denial ([`is_load_shed`]) is acknowledged the same way;
    /// - everything else (denials, failures, admin and non-journaled
    ///   mutations, or reads under [`ReadAck::Durable`]) waits for an urgent
    ///   group fsync before the caller may respond.
    #[allow(clippy::too_many_arguments)]
    fn append(
        &self,
        category: &str,
        operation: &str,
        operation_id: &str,
        outcome: &str,
        collection: Option<&str>,
        context: &AuditContext,
        error_code: Option<&str>,
        details: Value,
        durable: bool,
        journal_covered: bool,
    ) -> Result<()> {
        let append = |durable, wait| {
            self.append_inner(
                category,
                operation,
                operation_id,
                outcome,
                collection,
                context,
                error_code,
                &details,
                durable,
                false,
                wait,
            )
        };
        if !self.relaxed.load(Ordering::Acquire) {
            return append(durable, true).map(|_| ());
        }
        // An intent never precedes a response on its own: the operation's
        // outcome record follows it in the chain and decides the wait.
        if outcome == "intent" || journal_covered {
            append(false, false)?;
            self.wake_group_committer();
            return Ok(());
        }
        if !audit_append_waits(category, outcome, durable, self.read_ack()) {
            // [1] Append and observe the unsynced backlog under one lock.
            let mut flush = None;
            let (sequence, backlog) = self.append_locked(
                category,
                operation,
                operation_id,
                outcome,
                collection,
                context,
                error_code,
                &details,
                false,
                false,
                false,
                &mut flush,
            )?;
            // [2] A registry flush runs after the lock and can latch a writer
            //     error: re-check under the lock exactly as before.
            if let Some(flush) = flush {
                self.run_registry_flush(flush);
                return self.acknowledge_grouped(sequence);
            }
            // [3] Otherwise the append's own checks (open writer, no latched
            //     error) are the acknowledgement's checks; only shutdown can
            //     have changed since.
            if self.closed.load(Ordering::Acquire) {
                return Err(GaussError::AuditUnavailable(
                    "audit writer is shutting down".to_string(),
                ));
            }
            return self.finish_grouped_ack(sequence, backlog);
        }
        append(false, true).map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_inner(
        &self,
        category: &str,
        operation: &str,
        operation_id: &str,
        outcome: &str,
        collection: Option<&str>,
        context: &AuditContext,
        error_code: Option<&str>,
        details: &Value,
        durable: bool,
        once: bool,
        wait: bool,
    ) -> Result<u64> {
        let mut flush = None;
        let appended = self
            .append_locked(
                category,
                operation,
                operation_id,
                outcome,
                collection,
                context,
                error_code,
                details,
                durable,
                once,
                wait,
                &mut flush,
            )
            .map(|(sequence, _)| sequence);
        // The writer lock is released: other appends proceed during the
        // registry's merge, segment write and fsync.
        if let Some(flush) = flush {
            self.run_registry_flush(flush);
        }
        appended
    }

    #[allow(clippy::too_many_arguments)]
    fn append_locked(
        &self,
        category: &str,
        operation: &str,
        operation_id: &str,
        outcome: &str,
        collection: Option<&str>,
        context: &AuditContext,
        error_code: Option<&str>,
        details: &Value,
        durable: bool,
        once: bool,
        wait: bool,
        flush: &mut Option<registry::Flush>,
    ) -> Result<(u64, u64)> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("audit writer lock poisoned"))?;
        // Deduplication and append share this lock. A terminal ID may have
        // become visible before its group fsync, or before a failed sync.
        // Never acknowledge it merely because its bytes can be read back.
        // Every wait here precedes the chain position this append takes.
        let existing = loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(GaussError::AuditUnavailable(
                    "audit writer is shutting down".to_string(),
                ));
            }
            if let Some(error) = state.writer_error.as_deref() {
                return Err(audit_unavailable(invalid(error.to_string())));
            }
            let flushing = state.registry.flush_running();
            if !state.registry.make_room() {
                metrics::counter!("chirondb_audit_registry_backpressure_total").increment(1);
            } else if !once {
                break None;
            } else if let Some(existing) = state.registry.memory_terminal(operation_id)? {
                break Some(existing);
            } else if !flushing {
                break state.registry.terminal(operation_id)?;
            }
            state = self
                .commit
                .wait(state)
                .map_err(|_| invalid("audit group commit lock poisoned"))?;
        };
        if let Some(existing) = existing {
            let record = AuditRecord {
                schema_version: 2,
                sequence: 0,
                event_id: String::new(),
                timestamp_unix_ms: 0,
                category,
                operation,
                operation_id,
                outcome,
                collection,
                principal_id: &context.principal_id,
                tenant_id: context.tenant_id.as_deref(),
                transport: &context.transport,
                request_id: context.request_id.as_deref(),
                error_code,
                prev_record_hash: "",
                details: binding::Sanitized(details),
            };
            if existing.digest != binding::record_expected(&record)? {
                return Err(invalid(
                    "audit projection retry changed its committed semantics",
                ));
            }
            let frontier = state.sequence;
            if state.durable_sequence < frontier {
                state.urgent = true;
                self.commit.notify_all();
                self.wake_group_committer();
            }
            while state.durable_sequence < frontier && state.writer_error.is_none() {
                state = self
                    .commit
                    .wait(state)
                    .map_err(|_| invalid("audit group commit lock poisoned"))?;
            }
            if let Some(error) = state.writer_error.as_deref() {
                return Err(audit_unavailable(invalid(error.to_string())));
            }
            return Ok((
                frontier,
                state.sequence.saturating_sub(state.durable_sequence),
            ));
        }
        let rotate = (|| -> Result<()> {
            crate::failpoint::check("audit.before_rotate")?;
            // The length is read from the file, not tracked here: a segment
            // grown or replaced outside the writer must still rotate (and so
            // fail closed when its directory is gone).
            if state.file.metadata()?.len() >= AUDIT_SEGMENT_BYTES && state.group_pending > 0 {
                state.file.sync_all()?;
                state.durable_sequence = state.sequence;
                state.group_pending = 0;
                state.group_started = None;
                self.commit.notify_all();
            }
            rotate_if_needed(&mut state)
        })();
        if let Err(error) = rotate {
            // Rotation may have renamed the active file already. Recovery is
            // required before this writer can safely append again.
            state.writer_error = Some("audit rotation failed".into());
            self.commit.notify_all();
            return Err(audit_unavailable(error));
        }
        let next = state
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("audit sequence overflow"))?;
        let record = AuditRecord {
            schema_version: 2,
            sequence: next,
            event_id: uuid::Uuid::new_v4().to_string(),
            timestamp_unix_ms: now_ms(),
            category,
            operation,
            operation_id,
            outcome,
            collection,
            principal_id: &context.principal_id,
            tenant_id: context.tenant_id.as_deref(),
            transport: &context.transport,
            request_id: context.request_id.as_deref(),
            error_code,
            prev_record_hash: &state.previous_hash,
            details: binding::Sanitized(details),
        };
        let mut value = crate::relational::wal_decode::json(&record)?;
        let record_hash = hash_json_value(&value)?;
        value.reserve_extra(512)?;
        let value = value.try_map(|mut value| {
            value
                .as_object_mut()
                .ok_or_else(|| invalid("audit record is not an object"))?
                .insert(
                    "record_hash".to_string(),
                    Value::String(record_hash.clone()),
                );
            Ok(value)
        })?;
        let entry = match crate::failpoint::check("audit.before_registry_prepare")
            .and_then(|()| state.registry.prepare(&value, next))
        {
            Ok(entry) => entry,
            Err(error) => {
                // No audit bytes were appended. This preparation can retry,
                // but readiness must not hide a disk-full registry flush.
                state.preappend_unavailable = true;
                return Err(audit_unavailable(error));
            }
        };
        let frame = encode_audit_value(&value)?;
        if let Err(error) = crate::failpoint::check("audit.before_append")
            .and_then(|_| state.file.write_all(&frame.bytes).map_err(Into::into))
        {
            state.writer_error = Some("audit append failed".into());
            self.commit.notify_all();
            return Err(audit_unavailable(error));
        }
        state.sequence = next;
        state.previous_hash = record_hash;
        if let Some(entry) = entry
            && let Err(error) = state.registry.install(entry)
        {
            state.writer_error = Some("audit registry installation failed".into());
            self.commit.notify_all();
            return Err(audit_unavailable(error));
        }
        // Runs after this append releases the lock, whatever its outcome.
        *flush = state.registry.start_flush();
        // Clear while this append still owns the writer lock. A group-commit
        // waiter must not later erase a newer preparation failure.
        state.preappend_unavailable = false;
        if durable {
            if let Err(error) = crate::failpoint::check("audit.before_sync")
                .and_then(|_| state.file.sync_all().map_err(Into::into))
            {
                state.writer_error = Some("audit synchronization failed".into());
                self.commit.notify_all();
                return Err(audit_unavailable(error));
            }
            state.durable_sequence = next;
            state.group_pending = 0;
            state.group_started = None;
            self.commit.notify_all();
        } else {
            if state.group_pending == 0 {
                state.group_started = Some(Instant::now());
            }
            state.group_pending = state.group_pending.saturating_add(1);
            self.commit.notify_all();
            // A deferred owner either appends the following request event or
            // waits/drops its receipt. That boundary wakes the committer, so
            // decoding need not race an unnecessary authentication-only sync.
            if wait {
                state.urgent = true;
                self.commit.notify_all();
                self.wake_group_committer();
            }
            while wait && state.durable_sequence < next && state.writer_error.is_none() {
                state = self
                    .commit
                    .wait(state)
                    .map_err(|_| invalid("audit group commit lock poisoned"))?;
            }
            if let Some(error) = state.writer_error.as_deref() {
                return Err(audit_unavailable(invalid(error.to_string())));
            }
        }
        // The unsynced backlog this append leaves, for a grouped acknowledgement.
        Ok((next, state.sequence.saturating_sub(state.durable_sequence)))
    }

    fn recover_interrupted(&self, _root: &Path) -> Result<()> {
        registry::recover_orphans(self)
    }
}

impl Drop for AuditWriter {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.stop_group_committer();
    }
}

/// Recovery may see a complete frame whose writer died before fsync. Establish
/// durability before installing recovered IDs as acknowledged projections.
/// Synchronize directory entries too, including a newly created audit file.
fn sync_recovered_audit(file: &File, path: &Path) -> Result<()> {
    (|| {
        crate::failpoint::check("audit.before_recovery_sync")?;
        file.sync_all()?;
        if let Some(directory) = path.parent() {
            sync_directory(directory)?;
            if let Some(root) = directory.parent() {
                sync_directory(if root.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    root
                })?;
            }
        }
        Ok(())
    })()
    .map_err(audit_unavailable)
}

fn spawn_group_committer(
    state: std::sync::Weak<Mutex<WriterState>>,
    commit: std::sync::Weak<Condvar>,
    signal: Arc<(Mutex<GroupCommitSignal>, Condvar)>,
    wakeups: Arc<AtomicUsize>,
    relaxed: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("chirondb-audit-commit".to_string())
        .spawn(move || {
            loop {
                let (signal_lock, ready) = &*signal;
                let mut notification = signal_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !notification.pending && !notification.closed {
                    notification = ready
                        .wait(notification)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                if notification.closed {
                    return;
                }
                notification.pending = false;
                drop(notification);
                wakeups.fetch_add(1, Ordering::AcqRel);
                metrics::counter!("chirondb_audit_worker_wake_total").increment(1);

                let Some(state_lock) = state.upgrade() else {
                    return;
                };
                let Some(commit) = commit.upgrade() else {
                    return;
                };
                let mut state = match state_lock.lock() {
                    Ok(state) => state,
                    Err(_) => return,
                };
                if state.group_pending == 0 {
                    continue;
                }
                let (delay, max) = if relaxed.load(Ordering::Acquire) && !state.urgent {
                    (RELAXED_GROUP_COMMIT_DELAY, RELAXED_GROUP_COMMIT_MAX)
                } else {
                    (AUDIT_GROUP_COMMIT_DELAY, AUDIT_GROUP_COMMIT_MAX)
                };
                while state.group_pending < max && !state.urgent {
                    let started = state.group_started.unwrap_or_else(Instant::now);
                    let Some(remaining) = delay.checked_sub(started.elapsed()) else {
                        break;
                    };
                    let waited = commit.wait_timeout(state, remaining);
                    let Ok((next, timeout)) = waited else {
                        return;
                    };
                    state = next;
                    if timeout.timed_out() {
                        break;
                    }
                }
                // Sync a duplicate descriptor outside the writer lock, so
                // appends continue during the fsync and join the next group.
                // Rotation fsyncs the file it retires before renaming it.
                let target = state.sequence;
                let root_epoch = Arc::clone(&state.root_epoch);
                state.urgent = false;
                let file = state.file.try_clone();
                drop(state);
                let synced = crate::failpoint::check("audit.before_group_sync")
                    .and_then(|()| file.and_then(|file| file.sync_all()).map_err(Into::into));
                let mut state = match state_lock.lock() {
                    Ok(state) => state,
                    Err(_) => return,
                };
                let obsolete = !Arc::ptr_eq(&root_epoch, &state.root_epoch);
                drop(root_epoch);
                if obsolete {
                    // Reload established and notified its own durable
                    // frontier. This obsolete file no longer owns it.
                    commit.notify_all();
                    continue;
                }
                match synced {
                    Ok(()) => {
                        if state.durable_sequence < target {
                            state.durable_sequence = target;
                        }
                        state.group_pending =
                            usize::try_from(state.sequence.saturating_sub(state.durable_sequence))
                                .unwrap_or(usize::MAX);
                        if state.group_pending == 0 {
                            state.group_started = None;
                        } else {
                            state.group_started = Some(Instant::now());
                        }
                        metrics::counter!("chirondb_audit_worker_flush_total").increment(1);
                    }
                    Err(error) => {
                        state.writer_error = Some(format!("audit group commit failed: {error}"));
                    }
                }
                commit.notify_all();
                if state.writer_error.is_some() {
                    return;
                }
            }
        })
        .expect("spawn audit group committer")
}

/// Authentication and authorization records of a request that was let
/// through. Denials, failures, admin events and request envelopes are not.
fn is_successful_access(category: &str, outcome: &str) -> bool {
    matches!(category, "authentication" | "authorization" | "access")
        && matches!(outcome, "success" | "authorized")
}

/// A request rejected by work or rate admission. It records load, not a
/// security decision, so it is acknowledged like a successful access record.
fn is_load_shed(category: &str, outcome: &str) -> bool {
    category == "resource" && outcome == "denied"
}

/// Whether a standard-installation record waits for its group fsync before
/// the caller may respond. `read_ack` is `Durable` on protected installations.
fn audit_append_waits(category: &str, outcome: &str, durable: bool, read_ack: ReadAck) -> bool {
    durable
        || read_ack == ReadAck::Durable
        || !(is_successful_access(category, outcome) || is_load_shed(category, outcome))
}

pub fn audit_log_path(root: &Path) -> PathBuf {
    if root
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "generations")
        && let Some(data_dir) = root.parent().and_then(Path::parent)
    {
        return data_dir.join(AUDIT_LOG_FILE);
    }
    root.join(AUDIT_LOG_FILE)
}

fn audit_log_paths(root: &Path) -> Result<reader::Paths> {
    reader::Paths::new(root)
}

pub(crate) fn preserve_durable_log(live_root: &Path, staged_root: &Path) -> Result<()> {
    verify_hash_chain(live_root)?;
    let staged = audit_log_path(staged_root);
    let parent = staged.parent().expect("staged audit directory");
    fs::create_dir_all(parent)?;
    for path in audit_log_paths(staged_root)? {
        crate::fs_util::durable_remove_file(&path)?;
    }
    for path in audit_log_paths(live_root)? {
        let target = parent.join(
            path.file_name()
                .ok_or_else(|| invalid("audit log has no name"))?,
        );
        crate::fs_util::durable_copy(&path, &target)?;
    }
    sync_directory(parent)?;
    Ok(())
}

fn rotate_if_needed(state: &mut WriterState) -> Result<()> {
    rotate_if_needed_at(state, AUDIT_SEGMENT_BYTES)
}

fn rotate_if_needed_at(state: &mut WriterState, threshold: u64) -> Result<()> {
    if state.file.metadata()?.len() < threshold {
        return Ok(());
    }
    state.file.sync_all()?;
    let directory = state
        .path
        .parent()
        .ok_or_else(|| invalid("audit path has no parent"))?;
    let rotated = directory.join(format!("audit-{:020}.jsonl", state.sequence));
    if rotated.exists() {
        return Err(invalid(format!(
            "audit rotation destination already exists: {}",
            rotated.display()
        )));
    }
    fs::rename(&state.path, &rotated)?;
    sync_directory(directory)?;
    state.file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .append(true)
        .open(&state.path)?;
    state.file.sync_all()?;
    sync_directory(directory)
}

pub fn append_success(
    root: &Path,
    operation: &str,
    collection: Option<&str>,
    details: Value,
) -> Result<()> {
    append_record(root, operation, collection, "success", details)
}

fn append_record(
    root: &Path,
    operation: &str,
    collection: Option<&str>,
    outcome: &str,
    details: Value,
) -> Result<()> {
    let _guard = AUDIT_APPEND_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| GaussError::InvalidRequest("audit append lock poisoned".to_string()))?;
    let path = audit_log_path(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let (prev_record_hash, previous_sequence) = previous_record_state(root)?;
    let sequence = previous_sequence
        .checked_add(1)
        .ok_or_else(|| GaussError::InvalidRequest("audit sequence overflow".to_string()))?;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let operation_id = uuid::Uuid::new_v4().to_string();
    let record = AuditRecord {
        schema_version: 2,
        sequence,
        event_id: uuid::Uuid::new_v4().to_string(),
        timestamp_unix_ms: now_ms(),
        category: "mutation",
        operation,
        operation_id: &operation_id,
        outcome,
        collection,
        principal_id: "embedded-system",
        tenant_id: None,
        transport: "embedded",
        request_id: None,
        error_code: None,
        prev_record_hash: &prev_record_hash,
        details: binding::Sanitized(&details),
    };
    let mut value = crate::relational::wal_decode::json(&record)?;
    let record_hash = hash_json_value(&value)?;
    value.reserve_extra(512)?;
    let value = value.try_map(|mut value| {
        value
            .as_object_mut()
            .ok_or_else(|| invalid("audit record is not an object"))?
            .insert("record_hash".to_string(), Value::String(record_hash));
        Ok(value)
    })?;
    write_audit_value(&mut file, &value)?;
    file.sync_all()?;
    Ok(())
}

pub fn verify_hash_chain(root: &Path) -> Result<()> {
    verify_hash_chain_prefix(root, None)
}

fn verify_hash_chain_prefix(root: &Path, active_prefix_len: Option<u64>) -> Result<()> {
    scan_verified(root, active_prefix_len, |_, _| Ok(())).map(|_| ())
}

fn scan_verified(
    root: &Path,
    active_prefix_len: Option<u64>,
    mut visitor: impl FnMut(&Value, u64) -> Result<()>,
) -> Result<(String, u64)> {
    scan_verified_from(root, active_prefix_len, None, &mut visitor)
}

fn scan_verified_from(
    root: &Path,
    active_prefix_len: Option<u64>,
    checkpoint: Option<&checkpoint::Checkpoint>,
    mut visitor: impl FnMut(&Value, u64) -> Result<()>,
) -> Result<(String, u64)> {
    let mut memory = crate::relational::wal_decode::MetadataCharge::default();
    memory.prepare(root.as_os_str().len() as u64 + 1024)?;
    let mut expected_prev = checkpoint.map_or_else(genesis_hash, |c| c.previous_hash.clone());
    let mut expected_sequence = checkpoint.map_or(Ok(1), |c| {
        c.sequence
            .checked_add(1)
            .ok_or_else(|| invalid("audit sequence overflow"))
    })?;
    let mut index = usize::try_from(expected_sequence - 1)
        .map_err(|_| invalid("audit sequence exceeds usize"))?;
    let active = audit_log_path(root);
    for (position, path) in audit_log_paths(root)?.into_iter().enumerate() {
        if checkpoint.is_some_and(|c| position < c.closed_segments) {
            continue;
        }
        let mut file = OpenOptions::new().read(true).open(&path)?;
        let offset = if let Some(c) = checkpoint.filter(|c| position == c.closed_segments) {
            file.seek(SeekFrom::Start(c.active_bytes))?;
            c.active_bytes
        } else {
            0
        };
        let limit = if path == active {
            active_prefix_len.map_or(u64::MAX, |end| end.saturating_sub(offset))
        } else {
            u64::MAX
        };
        let mut lines = reader::Lines::new(file.take(limit))?;
        while let Some(line) = lines.next()? {
            if line.trim().is_empty() {
                continue;
            }
            reader::decode(line)?.consume(|mut value| {
                let object = value
                    .as_object_mut()
                    .ok_or_else(|| invalid_chain(index, "record is not an object"))?;
                if index == 0 && object.get("schema_version").is_none() {
                    expected_prev = legacy_genesis_hash();
                }
                let record_hash = object
                    .remove("record_hash")
                    .ok_or_else(|| invalid_chain(index, "missing record_hash"))?;
                let record_hash = record_hash
                    .as_str()
                    .ok_or_else(|| invalid_chain(index, "invalid record_hash"))?;
                let prev = object
                    .get("prev_record_hash")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid_chain(index, "missing prev_record_hash"))?;
                if prev != expected_prev {
                    return Err(invalid_chain(index, "prev_record_hash mismatch"));
                }
                if let Some(sequence) = object.get("sequence").and_then(Value::as_u64)
                    && sequence != expected_sequence
                {
                    return Err(invalid_chain(index, "non-linear sequence"));
                }
                if hash_json_value(&value)? != record_hash {
                    return Err(invalid_chain(index, "record_hash mismatch"));
                }
                visitor(&value, expected_sequence)?;
                expected_prev.clear();
                expected_prev.push_str(record_hash);
                expected_sequence = expected_sequence
                    .checked_add(1)
                    .ok_or_else(|| invalid("audit sequence overflow"))?;
                index += 1;
                Ok(())
            })?;
        }
    }
    Ok((expected_prev, expected_sequence - 1))
}

pub(crate) fn repair_active_tail(root: &Path) -> Result<()> {
    let path = audit_log_path(root);
    if !path.try_exists()? {
        return Ok(());
    }
    if !fs::symlink_metadata(&path)?.file_type().is_file() {
        return Err(invalid("active audit log is not a regular file"));
    }
    let mut memory = crate::relational::wal_decode::MetadataCharge::default();
    memory.prepare(path.as_os_str().len() as u64 + 8192)?;
    let mut input = File::open(&path)?;
    let length = input.metadata()?.len();
    if length == 0 {
        return Ok(());
    }
    input.seek(SeekFrom::End(-1))?;
    let mut last = [0; 1];
    input.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(());
    }
    let mut end = length;
    let mut buffer = [0; 4096];
    let prefix_len = loop {
        crate::relational::check_sql_cancelled()?;
        let start = end.saturating_sub(buffer.len() as u64);
        if length - start > (crate::wal::MAX_WAL_RECORD_BYTES * 2 + 4096) as u64 {
            return Err(invalid("audit tail exceeds maximum frame size"));
        }
        input.seek(SeekFrom::Start(start))?;
        let count = (end - start) as usize;
        input.read_exact(&mut buffer[..count])?;
        if let Some(index) = buffer[..count].iter().rposition(|b| *b == b'\n') {
            break start + index as u64 + 1;
        }
        if start == 0 {
            break 0;
        }
        end = start;
    };
    input.seek(SeekFrom::Start(prefix_len))?;
    let mut lines = reader::Lines::new(input.take(length - prefix_len))?;
    let tail = lines.next()?.ok_or_else(|| invalid("missing audit tail"))?;
    let complete = match reader::decode(tail) {
        Ok(_) => true,
        Err(GaussError::Json(error))
            if error.is_eof() && !tail.starts_with(ENCRYPTED_AUDIT_PREFIX) =>
        {
            false
        }
        // Authentication, missing key, cancellation, admission and complete
        // malformed records cannot be mistaken for an unacknowledged tail.
        Err(error) => {
            if reader::encrypted_tail_is_truncated(tail)? {
                false
            } else {
                return Err(error);
            }
        }
    };
    verify_hash_chain_prefix(root, (!complete).then_some(prefix_len))?;
    let mut file = OpenOptions::new()
        .write(true)
        .append(complete)
        .open(&path)?;
    if complete {
        file.write_all(b"\n")?;
    } else {
        file.set_len(prefix_len)?;
    }
    file.sync_all()?;
    if let Some(directory) = path.parent() {
        sync_directory(directory)?;
    }
    Ok(())
}

/// Test evidence only; this is not a tenant-facing audit export API.
#[cfg(test)]
pub(crate) fn records_for_test(root: &Path) -> Result<Vec<Value>> {
    let mut records = Vec::new();
    for path in audit_log_paths(root)? {
        for line in BufReader::new(OpenOptions::new().read(true).open(path)?).lines() {
            let line = line?;
            if !line.trim().is_empty() {
                records.push(decode_audit_line(&line)?);
            }
        }
    }
    Ok(records)
}

fn previous_record_state(root: &Path) -> Result<(String, u64)> {
    scan_verified(root, None, |_, _| Ok(()))
}

struct OutputFrame {
    bytes: Vec<u8>,
    _memory: crate::relational::wal_decode::MetadataCharge,
}

fn encode_audit_value(value: &Value) -> Result<OutputFrame> {
    let plaintext =
        crate::relational::wal_decode::encode_limited(value, crate::wal::MAX_WAL_RECORD_BYTES)?;
    let mut admission = crate::relational::wal_decode::FrameAdmission::new()?;
    admission.prepare(plaintext.len(), false)?;
    let encoded = encryption::encode_persistent(FileType::Audit, &plaintext)?;
    let mut memory = crate::relational::wal_decode::MetadataCharge::default();
    let capacity = encoded
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(128))
        .ok_or_else(|| invalid("audit output frame overflow"))?;
    memory.prepare(capacity as u64)?;
    let mut frame = Vec::new();
    frame
        .try_reserve_exact(capacity)
        .map_err(|_| invalid("audit output allocation failed"))?;
    if encryption::is_encrypted(encoded.as_ref()) {
        frame.extend_from_slice(ENCRYPTED_AUDIT_PREFIX.as_bytes());
        // Encode directly into the admitted destination; no second base64 String.
        let start = frame.len();
        frame.resize(start + encoded.len().div_ceil(3) * 4, 0);
        STANDARD
            .encode_slice(encoded.as_ref(), &mut frame[start..])
            .map_err(|error| invalid(format!("audit encoding failed: {error}")))?;
    } else {
        frame.extend_from_slice(encoded.as_ref());
    }
    frame.push(b'\n');
    Ok(OutputFrame {
        bytes: frame,
        _memory: memory,
    })
}

fn write_audit_value(file: &mut File, value: &Value) -> Result<()> {
    file.write_all(&encode_audit_value(value)?.bytes)?;
    Ok(())
}

#[cfg(test)]
fn decode_audit_line(line: &str) -> Result<Value> {
    reader::decode(line)?.consume(Ok)
}

pub(crate) fn audit_unavailable(error: GaussError) -> GaussError {
    match error {
        GaussError::AuditUnavailable(_) | GaussError::ResourceExhausted(_) => error,
        GaussError::InvalidRequest(ref message) if message == "query canceled" => error,
        other => GaussError::AuditUnavailable(other.to_string()),
    }
}

fn hash_json_value(value: &Value) -> Result<String> {
    let digest = binding::digest(value)?;
    Ok(hex_digest(&digest))
}

fn hex_digest(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn invalid(message: impl Into<String>) -> GaussError {
    GaussError::InvalidRequest(message.into())
}

fn hash_bytes(bytes: &[u8]) -> String {
    hex_digest(&Sha256::digest(bytes))
}

fn genesis_hash() -> String {
    hash_bytes(b"chirondb-audit-genesis-v2")
}

fn legacy_genesis_hash() -> String {
    hash_bytes(b"gaussdb-audit-genesis-v1")
}

fn invalid_chain(index: usize, message: &str) -> GaussError {
    GaussError::InvalidRequest(format!("audit hash chain record {index}: {message}"))
}

#[cfg(test)]
mod projection_tests;

#[cfg(test)]
mod tests {
    use std::{io::Write as _, sync::Arc};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn committed_transaction_duplicate_rejects_changed_audit_context() {
        let temp = tempfile::tempdir().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let id = crate::transaction_journal::TransactionId::new();
        let audit = crate::transaction_journal::TransactionAudit::mutation(
            "insert",
            None,
            &AuditContext::embedded(),
            serde_json::json!({"rows": 1}),
        );
        writer.project_committed_transaction(id, &audit).unwrap();
        let mut changed = audit.clone();
        changed.principal_id = "another-principal".into();
        assert!(writer.project_committed_transaction(id, &changed).is_err());
        writer.project_committed_transaction(id, &audit).unwrap();
        assert_eq!(records_for_test(temp.path()).unwrap().len(), 1);
    }

    #[test]
    fn recovered_transaction_presence_requires_durable_open_writer() {
        let temp = tempfile::tempdir().unwrap();
        let id = crate::transaction_journal::TransactionId::new();
        let audit = crate::transaction_journal::TransactionAudit::mutation(
            "insert",
            None,
            &AuditContext::embedded(),
            Value::Null,
        );
        let writer = AuditWriter::open(temp.path()).unwrap();
        assert!(!writer.has_durable_transaction_projection(id).unwrap());
        writer.project_committed_transaction(id, &audit).unwrap();
        assert!(writer.has_durable_transaction_projection(id).unwrap());
        writer.flush_and_shutdown().unwrap();
        assert!(matches!(
            writer.has_durable_transaction_projection(id),
            Err(GaussError::AuditUnavailable(_))
        ));
        drop(writer);
        let writer = AuditWriter::open(temp.path()).unwrap();
        assert!(writer.has_durable_transaction_projection(id).unwrap());
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn transaction_presence_never_acknowledges_failed_audit_sync() {
        let temp = tempfile::tempdir().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let id = crate::transaction_journal::TransactionId::new();
        let audit = crate::transaction_journal::TransactionAudit::mutation(
            "insert",
            None,
            &AuditContext::embedded(),
            Value::Null,
        );
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        {
            let _env = crate::failpoint::test_env("error:audit.before_sync", &marker, &release);
            assert!(writer.project_committed_transaction(id, &audit).is_err());
        }
        assert!(matches!(
            writer.has_durable_transaction_projection(id),
            Err(GaussError::AuditUnavailable(_))
        ));
    }

    #[test]
    fn startup_preserves_complete_record_missing_final_delimiter() {
        let temp = TempDir::new().unwrap();
        append_success(temp.path(), "first", None, Value::Null).unwrap();
        let path = audit_log_path(temp.path());
        let mut contents = fs::read(&path).unwrap();
        assert_eq!(contents.pop(), Some(b'\n'));
        fs::write(&path, contents).unwrap();

        let writer = AuditWriter::open(temp.path()).unwrap();
        writer
            .record(AuditEvent {
                category: "mutation",
                operation: "second",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: true,
            })
            .unwrap();
        drop(writer);

        verify_hash_chain(temp.path()).unwrap();
        let contents = fs::read_to_string(path).unwrap();
        assert!(contents.ends_with('\n'));
        assert_eq!(contents.lines().count(), 2);
    }

    #[test]
    fn startup_trims_incomplete_active_tail_before_next_record() {
        let temp = TempDir::new().unwrap();
        append_success(temp.path(), "first", None, Value::Null).unwrap();
        let path = audit_log_path(temp.path());
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"partial\"")
            .unwrap();

        let writer = AuditWriter::open(temp.path()).unwrap();
        writer
            .record(AuditEvent {
                category: "mutation",
                operation: "second",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: true,
            })
            .unwrap();
        drop(writer);

        verify_hash_chain(temp.path()).unwrap();
        let contents = fs::read_to_string(path).unwrap();
        assert_eq!(contents.lines().count(), 2);
        assert!(!contents.contains("partial"));
    }

    #[test]
    fn concurrent_appends_keep_a_single_linear_chain() {
        let temp = Arc::new(TempDir::new().unwrap());
        let threads = (0..8)
            .map(|_| {
                let temp = temp.clone();
                std::thread::spawn(move || {
                    for _ in 0..32 {
                        append_success(temp.path(), "read", None, Value::Null).unwrap();
                    }
                })
            })
            .collect::<Vec<_>>();
        for thread in threads {
            thread.join().unwrap();
        }

        verify_hash_chain(temp.path()).unwrap();
        let contents = fs::read_to_string(audit_log_path(temp.path())).unwrap();
        assert_eq!(contents.lines().count(), 256);
    }

    #[test]
    fn one_writer_serializes_concurrent_intent_outcome_pairs() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let threads = (0..8)
            .map(|_| {
                let writer = writer.clone();
                std::thread::spawn(move || {
                    for _ in 0..16 {
                        writer
                            .operation("upsert", Some("docs"), AuditContext::embedded())
                            .unwrap()
                            .success(serde_json::json!({"points": 1}))
                            .unwrap();
                    }
                })
            })
            .collect::<Vec<_>>();
        for thread in threads {
            thread.join().unwrap();
        }
        verify_hash_chain(temp.path()).unwrap();
        let contents = fs::read_to_string(audit_log_path(temp.path())).unwrap();
        assert_eq!(contents.lines().count(), 8 * 16 * 2);
    }

    #[test]
    fn operation_category_is_preserved_for_query_audits() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        writer
            .operation_in_category(
                "query",
                "graph.allow_degraded_search",
                Some("docs"),
                AuditContext {
                    principal_id: "alice".to_string(),
                    tenant_id: Some("acme".to_string()),
                    transport: "test".to_string(),
                    request_id: Some("request-1".to_string()),
                },
            )
            .unwrap()
            .success(serde_json::json!({"allow_degraded": true}))
            .unwrap();

        let records = fs::read_to_string(audit_log_path(temp.path())).unwrap();
        let records = records
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|record| record["category"] == "query"));
        assert!(
            records
                .iter()
                .all(|record| record["operation"] == "graph.allow_degraded_search")
        );
        assert_eq!(records[1]["principal_id"], "alice");
        assert_eq!(records[1]["tenant_id"], "acme");
        assert_eq!(records[1]["outcome"], "success");
    }

    #[test]
    fn deferred_authentication_is_durable_with_following_access_and_reopens() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let context = AuditContext::embedded();
        let event = |operation| AuditEvent {
            category: "access",
            operation,
            outcome: "success",
            collection: Some("docs"),
            context: &context,
            error_code: None,
            details: Value::Null,
            durable: false,
        };
        let receipt = writer.record_deferred(event("authenticate")).unwrap();
        assert_eq!(writer.pending.load(Ordering::Acquire), 1);
        writer.record(event("authorize")).unwrap();
        receipt.wait().unwrap();
        assert_eq!(writer.pending.load(Ordering::Acquire), 0);
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 2);
        writer.flush_and_shutdown().unwrap();
        drop(writer);
        let reopened = AuditWriter::open(temp.path()).unwrap();
        assert_eq!(reopened.state.lock().unwrap().durable_sequence, 2);
        let records = records_for_test(temp.path()).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["operation"], "authenticate");
        assert_eq!(records[1]["operation"], "authorize");
        verify_hash_chain(temp.path()).unwrap();
    }

    #[test]
    fn cancelled_deferred_audit_waits_and_releases_admission() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let receipt = writer
            .record_deferred(AuditEvent {
                category: "authentication",
                operation: "search",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            })
            .unwrap();
        drop(receipt);
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 1);
        assert_eq!(writer.pending.load(Ordering::Acquire), 0);
        verify_hash_chain(temp.path()).unwrap();
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn group_sync_does_not_hold_append_lock_or_acknowledge_later_writes() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let context = AuditContext::embedded();
        let event = || AuditEvent {
            category: "access",
            operation: "search",
            outcome: "success",
            collection: None,
            context: &context,
            error_code: None,
            details: Value::Null,
            durable: false,
        };
        let first = writer.record_deferred(event()).unwrap();
        let first_waiter = std::thread::spawn(move || first.wait());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let paused = marker.exists();
        let (send, receive) = std::sync::mpsc::channel();
        let append_writer = writer.clone();
        let appender = std::thread::spawn(move || {
            send.send(append_writer.record_deferred(AuditEvent {
                category: "access",
                operation: "later",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            }))
            .unwrap();
        });
        let appended = receive.recv_timeout(Duration::from_secs(5));
        // Release before assertions or receipt drops: a failed regression
        // must not strand the worker at the deterministic storage boundary.
        std::fs::write(&release, b"continue").unwrap();
        first_waiter.join().unwrap().unwrap();
        appender.join().unwrap();
        assert!(paused, "group committer did not reach storage boundary");
        let later = appended
            .expect("an fsync must not block the append lock")
            .unwrap();
        {
            let state = writer.state.lock().unwrap();
            assert_eq!(state.sequence, 2);
            assert_eq!(state.durable_sequence, 1);
            assert_eq!(state.group_pending, 1);
        }
        later.wait().unwrap();
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 2);
        assert_eq!(writer.pending.load(Ordering::Acquire), 0);
        verify_hash_chain(temp.path()).unwrap();
    }

    fn grouped_read_event(context: &AuditContext) -> AuditEvent<'_> {
        AuditEvent {
            category: "access",
            operation: "grpc_request",
            outcome: "authorized",
            collection: Some("docs"),
            context,
            error_code: None,
            details: Value::Null,
            durable: false,
        }
    }

    #[test]
    fn grouped_read_after_the_audit_directory_fails_is_not_acknowledged() {
        // The MCP interoperability gate breaks audit storage from outside: it
        // grows the active segment to the rotation size, then replaces the
        // audit directory with a file. The next read must rotate, fail and be
        // refused rather than served.
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let context = AuditContext::embedded();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        writer
            .record_deferred(grouped_read_event(&context))
            .unwrap()
            .acknowledge_read()
            .unwrap();
        let audit = temp.path().join("audit");
        std::fs::OpenOptions::new()
            .write(true)
            .open(audit.join("audit.jsonl"))
            .unwrap()
            .set_len(AUDIT_SEGMENT_BYTES)
            .unwrap();
        std::fs::rename(&audit, temp.path().join("audit-disabled")).unwrap();
        std::fs::write(&audit, "audit storage failed").unwrap();
        let served = writer
            .record_deferred(grouped_read_event(&context))
            .and_then(|receipt| receipt.acknowledge_read());
        assert!(
            matches!(served, Err(GaussError::AuditUnavailable(_))),
            "{served:?}"
        );
    }

    #[test]
    fn read_ack_defaults_to_durable_and_grouped_reads_become_durable() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        assert_eq!(writer.read_ack(), ReadAck::Durable);
        let context = AuditContext::embedded();
        writer
            .record_deferred(grouped_read_event(&context))
            .unwrap()
            .acknowledge_read()
            .unwrap();
        // Durable mode is wait(): acknowledged means synced.
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 1);
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        assert_eq!(writer.read_ack(), ReadAck::Grouped);
        for _ in 0..10 {
            writer
                .record_deferred(grouped_read_event(&context))
                .unwrap()
                .acknowledge_read()
                .unwrap();
        }
        assert_eq!(writer.pending.load(Ordering::Acquire), 0);
        writer.flush_and_shutdown().unwrap();
        drop(writer);
        let reopened = AuditWriter::open(temp.path()).unwrap();
        assert_eq!(reopened.state.lock().unwrap().durable_sequence, 11);
        verify_hash_chain(temp.path()).unwrap();
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn grouped_read_ack_returns_before_group_sync_and_durable_waits() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let context = AuditContext::embedded();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        let grouped = writer
            .record_deferred(grouped_read_event(&context))
            .unwrap()
            .acknowledge_read();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let paused = marker.exists();
        let unsynced = writer.state.lock().unwrap().durable_sequence;
        writer.set_read_ack(ReadAck::Durable);
        let durable_writer = writer.clone();
        let (send, receive) = std::sync::mpsc::channel();
        let durable = std::thread::spawn(move || {
            let context = AuditContext::embedded();
            let receipt = durable_writer
                .record_deferred(grouped_read_event(&context))
                .unwrap();
            send.send(receipt.acknowledge_read()).unwrap();
        });
        let early = receive.recv_timeout(Duration::from_millis(300));
        std::fs::write(&release, b"continue").unwrap();
        durable.join().unwrap();
        assert!(paused, "group committer did not reach storage boundary");
        grouped.expect("grouped read must not wait for the paused sync");
        assert_eq!(unsynced, 0, "grouped ack returned before its fsync");
        assert!(early.is_err(), "durable read returned before its fsync");
        receive.recv().unwrap().unwrap();
        writer.flush_and_shutdown().unwrap();
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 2);
        verify_hash_chain(temp.path()).unwrap();
    }

    #[test]
    fn audit_append_waits_only_spares_access_and_load_shed_under_grouped_ack() {
        use ReadAck::{Durable, Grouped};
        for (category, outcome, durable, ack, waits) in [
            ("resource", "denied", false, Grouped, false),
            ("resource", "denied", false, Durable, true),
            ("resource", "denied", true, Grouped, true),
            ("resource", "cancelled", false, Grouped, true),
            ("access", "success", false, Grouped, false),
            ("access", "success", false, Durable, true),
            ("authentication", "denied", false, Grouped, true),
            ("authentication", "denied", false, Durable, true),
            ("authorization", "denied", false, Grouped, true),
            ("authorization", "denied", false, Durable, true),
            ("access", "failure", false, Grouped, true),
            ("admin", "success", false, Grouped, true),
        ] {
            assert_eq!(
                audit_append_waits(category, outcome, durable, ack),
                waits,
                "{category}/{outcome} durable={durable} {ack:?}"
            );
        }
    }

    /// Nothing looks an ordinary access up again, so only its log record is
    /// kept. Before, every 512 requests rewrote part of the registry on disk.
    #[test]
    fn access_records_take_no_registry_entry() {
        let _isolated = crate::failpoint::isolate_from_env_failpoints();
        let temp = tempfile::tempdir().unwrap();
        let context = AuditContext::embedded();
        let event = |category: &'static str, outcome: &'static str| AuditEvent {
            category,
            operation: "http_read",
            outcome,
            collection: None,
            context: &context,
            error_code: None,
            details: Value::Null,
            durable: false,
        };
        let entries = |writer: &AuditWriter| {
            let mut state = writer.idle_registry().unwrap();
            state.registry.flush().unwrap();
            state.registry.disk().unwrap().cursor().unwrap().count()
        };
        {
            let writer = AuditWriter::open(temp.path()).unwrap();
            for _ in 0..5 {
                writer.record(event("access", "success")).unwrap();
                writer.record(event("resource", "denied")).unwrap();
            }
            assert_eq!(entries(&writer), 0);
            writer.record(event("access", "failure")).unwrap();
            writer.record(event("admin", "success")).unwrap();
            assert_eq!(entries(&writer), 2);
            // An intent is always closed by its terminal, whatever its category.
            let intent = writer
                .begin_in_category("access", "export", None, context.clone())
                .unwrap();
            writer
                .finish(&intent, "success", None, Value::Null)
                .unwrap();
            assert_eq!(entries(&writer), 4);
            assert_eq!(writer.state.lock().unwrap().sequence, 14);
            writer.flush_and_shutdown().unwrap();
        }
        // Without a checkpoint the log is read again, and nothing is an orphan.
        let writer = AuditWriter::open(temp.path()).unwrap();
        assert_eq!(writer.state.lock().unwrap().sequence, 14);
        writer.flush_and_shutdown().unwrap();
        verify_hash_chain(temp.path()).unwrap();
    }

    /// A load-shed record joins the chain like a successful access record:
    /// under grouped acknowledgement it neither waits for nor urges the group
    /// fsync. A durable acknowledgement still waits.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn resource_denial_returns_before_group_fsync() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let context = AuditContext::embedded();
        writer
            .record(access_event(&context, "authentication", "success", false))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let paused = marker.exists();
        let shed = {
            let writer = writer.clone();
            returns_early(move || {
                let context = AuditContext::embedded();
                writer.record(access_event(&context, "resource", "denied", false))
            })
        };
        let (unsynced, urgent) = {
            let state = writer.state.lock().unwrap();
            (state.durable_sequence, state.urgent)
        };
        writer.set_read_ack(ReadAck::Durable);
        let durable = {
            let writer = writer.clone();
            returns_early(move || {
                let context = AuditContext::embedded();
                writer.record(access_event(&context, "resource", "denied", false))
            })
        };
        std::fs::write(&release, b"continue").unwrap();
        shed.1.join().unwrap();
        durable.1.join().unwrap();
        assert!(paused, "group committer did not reach storage boundary");
        assert!(shed.0, "a grouped load-shed record waited for its fsync");
        assert_eq!(unsynced, 0, "load-shed ack returned before its fsync");
        assert!(!urgent, "a load-shed record must not urge the group commit");
        assert!(!durable.0, "a durable load-shed record returned early");
        writer.flush_and_shutdown().unwrap();
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 3);
        verify_hash_chain(temp.path()).unwrap();
    }

    fn access_event<'a>(
        context: &'a AuditContext,
        category: &'a str,
        outcome: &'a str,
        durable: bool,
    ) -> AuditEvent<'a> {
        AuditEvent {
            category,
            operation: "policy",
            outcome,
            collection: Some("docs"),
            context,
            error_code: (outcome != "success").then_some("denied"),
            details: Value::Null,
            durable,
        }
    }

    /// Spawn `work` and report whether it finished within 300 ms.
    #[cfg(feature = "fault-injection")]
    fn returns_early(work: impl FnOnce() -> Result<()> + Send + 'static) -> (bool, JoinHandle<()>) {
        let (send, receive) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || send.send(work()).unwrap());
        let early = receive.recv_timeout(Duration::from_millis(300));
        let finished = early.is_ok();
        if let Ok(result) = early {
            result.unwrap();
        }
        (
            finished,
            std::thread::spawn(move || {
                handle.join().unwrap();
                if !finished {
                    receive.recv().unwrap().unwrap();
                }
            }),
        )
    }

    #[test]
    fn protected_installations_always_acknowledge_reads_durably() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        writer.set_read_ack(ReadAck::Grouped);
        assert_eq!(writer.read_ack(), ReadAck::Durable);
        writer.set_relaxed(true);
        assert_eq!(writer.read_ack(), ReadAck::Grouped);
        let context = AuditContext::embedded();
        writer.set_relaxed(false);
        writer
            .record(access_event(&context, "authentication", "success", false))
            .unwrap();
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 1);
    }

    /// Standard installation, grouped acknowledgement: only successful access
    /// events and journal-covered mutation records skip the fsync wait.
    /// Denials, failures and unjournaled mutations stay durable before the
    /// caller may respond, even while the group sync is stalled.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn standard_profile_keeps_denials_and_unjournaled_mutations_durable() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let context = AuditContext::embedded();
        writer
            .record(access_event(&context, "authentication", "success", false))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(marker.exists(), "group committer did not reach its sync");

        let mut early = Vec::new();
        let mut waiters = Vec::new();
        for (label, category, outcome, durable) in [
            ("authorized read", "access", "success", false),
            ("authentication denial", "authentication", "denied", false),
            ("authorization denial", "authorization", "denied", false),
            ("failed read", "access", "failure", false),
            ("admin event", "admin", "success", false),
            ("unjournaled mutation", "mutation", "success", true),
        ] {
            let writer = writer.clone();
            let (finished, waiter) = returns_early(move || {
                let context = AuditContext::embedded();
                writer.record(access_event(&context, category, outcome, durable))
            });
            early.push((label, finished));
            waiters.push(waiter);
        }
        let journaled = {
            let writer = writer.clone();
            returns_early(move || {
                writer
                    .operation("upsert", Some("docs"), AuditContext::embedded())?
                    .success_journaled(Value::Null)
            })
        };
        let unjournaled = {
            let writer = writer.clone();
            returns_early(move || {
                writer
                    .operation("compact", Some("docs"), AuditContext::embedded())?
                    .success(Value::Null)
            })
        };
        std::fs::write(&release, b"continue").unwrap();
        for waiter in waiters {
            waiter.join().unwrap();
        }
        journaled.1.join().unwrap();
        unjournaled.1.join().unwrap();
        assert_eq!(
            early,
            vec![
                ("authorized read", true),
                ("authentication denial", false),
                ("authorization denial", false),
                ("failed read", false),
                ("admin event", false),
                ("unjournaled mutation", false),
            ]
        );
        assert!(journaled.0, "a journal-covered success must not wait");
        assert!(!unjournaled.0, "an unjournaled operation must wait");
        writer.flush_and_shutdown().unwrap();
        verify_hash_chain(temp.path()).unwrap();
    }

    /// Track A: a standard installation forced to `Durable` waits for the
    /// fsync of a successful access record too.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn standard_profile_durable_read_ack_waits_for_access_fsync() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Durable);
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let (finished, waiter) = {
            let writer = writer.clone();
            returns_early(move || {
                let context = AuditContext::embedded();
                writer.record(access_event(&context, "authentication", "success", false))
            })
        };
        std::fs::write(&release, b"continue").unwrap();
        waiter.join().unwrap();
        assert!(
            !finished,
            "a durable acknowledgement returned before its fsync"
        );
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 1);
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn grouped_read_backlog_cap_applies_backpressure() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        let context = AuditContext::embedded();
        let mut immediate = Vec::new();
        for _ in 1..AUDIT_GROUPED_UNSYNCED_MAX {
            immediate.push(
                writer
                    .record_deferred(grouped_read_event(&context))
                    .unwrap()
                    .acknowledge_read(),
            );
        }
        let capped_writer = writer.clone();
        let (send, receive) = std::sync::mpsc::channel();
        let capped = std::thread::spawn(move || {
            let context = AuditContext::embedded();
            let receipt = capped_writer
                .record_deferred(grouped_read_event(&context))
                .unwrap();
            send.send(receipt.acknowledge_read()).unwrap();
        });
        let early = receive.recv_timeout(Duration::from_millis(300));
        std::fs::write(&release, b"continue").unwrap();
        capped.join().unwrap();
        assert!(immediate.iter().all(Result::is_ok));
        assert!(early.is_err(), "the capped read must wait for durability");
        receive.recv().unwrap().unwrap();
        writer.flush_and_shutdown().unwrap();
        assert_eq!(
            writer.state.lock().unwrap().durable_sequence,
            AUDIT_GROUPED_UNSYNCED_MAX
        );
        verify_hash_chain(temp.path()).unwrap();
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn grouped_read_fails_closed_after_group_sync_failure() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("error:audit.before_group_sync", &marker, &release);
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        let context = AuditContext::embedded();
        // The first ack may return before the injected sync failure lands.
        let _ = writer
            .record_deferred(grouped_read_event(&context))
            .unwrap()
            .acknowledge_read();
        let deadline = Instant::now() + Duration::from_secs(10);
        while writer.is_available() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!writer.is_available(), "sync failure did not latch");
        assert!(
            writer
                .record_deferred(grouped_read_event(&context))
                .is_err()
        );
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 0);
        assert!(writer.flush_and_shutdown().is_err());
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn older_group_sync_cannot_regress_a_rotated_durable_append() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let first = writer
            .record_deferred(AuditEvent {
                category: "access",
                operation: "first",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            })
            .unwrap();
        let first_waiter = std::thread::spawn(move || first.wait());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let paused = marker.exists();
        let (send, receive) = std::sync::mpsc::channel();
        let append_writer = writer.clone();
        let appender = std::thread::spawn(move || {
            rotate_if_needed_at(&mut append_writer.state.lock().unwrap(), 0).unwrap();
            send.send(append_writer.record(AuditEvent {
                category: "access",
                operation: "new-file",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: true,
            }))
            .unwrap();
        });
        let appended = receive.recv_timeout(Duration::from_secs(5));
        std::fs::write(&release, b"continue").unwrap();
        first_waiter.join().unwrap().unwrap();
        appender.join().unwrap();
        assert!(paused);
        appended
            .expect("a pinned old file must permit a new durable append")
            .unwrap();
        let state = writer.state.lock().unwrap();
        assert_eq!(state.sequence, 2);
        assert_eq!(state.durable_sequence, 2);
        assert_eq!(state.group_pending, 0);
        assert!(state.group_started.is_none());
        drop(state);
        verify_hash_chain(temp.path()).unwrap();
        assert_eq!(records_for_test(temp.path()).unwrap().len(), 2);
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn root_reload_preserves_pending_receipts_during_an_old_file_sync() {
        let temp = TempDir::new().unwrap();
        let staged = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let old_epoch = Arc::downgrade(&writer.state.lock().unwrap().root_epoch);
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let first = writer
            .record_deferred(AuditEvent {
                category: "access",
                operation: "first",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            })
            .unwrap();
        let first_waiter = std::thread::spawn(move || first.wait());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let paused = marker.exists();
        let (send, receive) = std::sync::mpsc::channel();
        let append_writer = writer.clone();
        let live_root = temp.path().to_owned();
        let new_root = staged.path().to_owned();
        let appender = std::thread::spawn(move || {
            preserve_durable_log(&live_root, &new_root).unwrap();
            append_writer.reload_after_root_swap(&new_root).unwrap();
            send.send(append_writer.record_deferred(AuditEvent {
                category: "access",
                operation: "new-root",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            }))
            .unwrap();
        });
        let appended = receive.recv_timeout(Duration::from_secs(5));
        std::fs::write(&release, b"continue").unwrap();
        first_waiter.join().unwrap().unwrap();
        appender.join().unwrap();
        assert!(paused);
        let later = appended
            .expect("verified reload must not wait for the obsolete file barrier")
            .unwrap();
        // Wait for the pinned old-root lease to drop, rather than guessing
        // whether a fixed sleep gave its completion enough scheduler time.
        let deadline = Instant::now() + Duration::from_secs(10);
        while old_epoch.strong_count() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(old_epoch.strong_count(), 0);
        {
            let state = writer.state.lock().unwrap();
            assert_eq!(state.sequence, 2);
            assert_eq!(state.durable_sequence, 1);
            assert_eq!(state.group_pending, 1);
        }
        later.wait().unwrap();
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 2);
        verify_hash_chain(staged.path()).unwrap();
        assert_eq!(records_for_test(staged.path()).unwrap().len(), 2);
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn receipt_can_start_a_barrier_before_its_owner_waits() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("pause:audit.before_group_sync", &marker, &release);
        let receipt = writer
            .record_deferred(AuditEvent {
                category: "access",
                operation: "search",
                outcome: "authorized",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            })
            .unwrap();
        receipt.request_durability();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let started = marker.exists();
        let durable = writer
            .state
            .try_lock()
            .map(|state| state.durable_sequence)
            .ok();
        std::fs::write(&release, b"continue").unwrap();
        receipt.wait().unwrap();
        assert!(
            started,
            "read CPU work must be able to overlap the storage barrier"
        );
        assert_eq!(durable, Some(0));
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 1);
        verify_hash_chain(temp.path()).unwrap();
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn deferred_group_sync_failure_is_not_acknowledged() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env = crate::failpoint::test_env("error:audit.before_group_sync", &marker, &release);
        let receipt = writer
            .record_deferred(AuditEvent {
                category: "authentication",
                operation: "search",
                outcome: "success",
                collection: None,
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            })
            .unwrap();
        assert!(receipt.wait().is_err());
        assert!(!writer.is_available());
        assert_eq!(writer.state.lock().unwrap().durable_sequence, 0);
        assert_eq!(writer.pending.load(Ordering::Acquire), 0);
        assert!(writer.flush_and_shutdown().is_err());
    }

    #[test]
    fn read_events_group_commit_and_wait_for_durability() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let threads = (0..AUDIT_GROUP_COMMIT_MAX)
            .map(|_| {
                let writer = writer.clone();
                std::thread::spawn(move || {
                    writer
                        .record(AuditEvent {
                            category: "access",
                            operation: "search",
                            outcome: "success",
                            collection: Some("docs"),
                            context: &AuditContext::embedded(),
                            error_code: None,
                            details: Value::Null,
                            durable: false,
                        })
                        .unwrap();
                })
            })
            .collect::<Vec<_>>();
        for thread in threads {
            thread.join().unwrap();
        }
        let state = writer.state.lock().unwrap();
        assert_eq!(state.durable_sequence, AUDIT_GROUP_COMMIT_MAX as u64);
        assert_eq!(state.group_pending, 0);
        drop(state);
        verify_hash_chain(temp.path()).unwrap();
    }

    #[test]
    fn group_committer_has_no_idle_timer_wakeups() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let baseline = writer.group_committer_wakeups();
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(writer.group_committer_wakeups(), baseline);

        writer
            .record(AuditEvent {
                category: "access",
                operation: "search",
                outcome: "success",
                collection: Some("docs"),
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: false,
            })
            .unwrap();
        assert_eq!(writer.group_committer_wakeups(), baseline + 1);
    }

    #[test]
    fn explicit_shutdown_is_idempotent_and_joins_after_writer_error() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        writer.state.lock().unwrap().writer_error = Some("injected failure".to_string());

        assert!(writer.flush_and_shutdown().is_err());
        assert!(writer.group_committer.handle.lock().unwrap().is_none());
        assert!(writer.flush_and_shutdown().is_err());
    }

    #[test]
    fn startup_marks_orphaned_intent_interrupted() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        let operation = writer
            .operation("restore", None, AuditContext::embedded())
            .unwrap();
        std::mem::forget(operation);
        drop(writer);

        let reopened = AuditWriter::open(temp.path()).unwrap();
        drop(reopened);
        verify_hash_chain(temp.path()).unwrap();
        let contents = fs::read_to_string(audit_log_path(temp.path())).unwrap();
        assert!(contents.lines().any(|line| line.contains("interrupted")));
    }

    #[test]
    fn rotated_segments_preserve_one_hash_chain() {
        let temp = TempDir::new().unwrap();
        let writer = AuditWriter::open(temp.path()).unwrap();
        writer
            .record(AuditEvent {
                category: "access",
                operation: "read",
                outcome: "success",
                collection: Some("docs"),
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: true,
            })
            .unwrap();
        {
            let mut state = writer.state.lock().unwrap();
            rotate_if_needed_at(&mut state, 0).unwrap();
        }
        writer
            .record(AuditEvent {
                category: "access",
                operation: "read",
                outcome: "success",
                collection: Some("docs"),
                context: &AuditContext::embedded(),
                error_code: None,
                details: Value::Null,
                durable: true,
            })
            .unwrap();
        verify_hash_chain(temp.path()).unwrap();
        assert_eq!(audit_log_paths(temp.path()).unwrap().len(), 2);
    }
}
