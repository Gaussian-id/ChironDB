//! Deferred projection markers.
//!
//! A projection marker says "this committed transaction is already in its
//! storage (or audit) file". Recovery skips re-projection for a marked
//! transaction, so a marker may become durable only after the projection it
//! names is fsynced. Writing both synchronously costs two fsyncs per commit.
//! Instead the projection is appended without fsync, the in-memory state is
//! updated at once, and the marker waits here. The background flusher, or a
//! barrier run before a projection WAL prefix is reclaimed, fsyncs the
//! projection file and only then appends the markers.
use super::*;
use std::collections::{HashMap, HashSet};

/// The file that holds a deferred projection.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum MarkerTarget {
    Collection(String),
    Relational,
    Audit,
}

#[derive(Debug, Default)]
pub(super) struct PendingMarkers {
    entries: Vec<(TransactionId, ProjectionKind, MarkerTarget)>,
    keys: HashSet<(TransactionId, ProjectionKind)>,
    /// The latest active segment of each storage target. Rotation and reset
    /// fsync a retired segment, so syncing the latest one covers the target.
    syncs: HashMap<MarkerTarget, (u64, Arc<crate::wal::DetachedSync>)>,
}

impl PendingMarkers {
    pub(super) fn push(&mut self, id: TransactionId, kind: ProjectionKind, target: MarkerTarget) {
        if self.keys.insert((id, kind)) {
            self.entries.push((id, kind, target));
        }
    }

    pub(super) fn contains(&self, id: TransactionId, kind: ProjectionKind) -> bool {
        self.keys.contains(&(id, kind))
    }

    fn take(
        &mut self,
        mut select: impl FnMut(&MarkerTarget) -> bool,
    ) -> Vec<(TransactionId, ProjectionKind, MarkerTarget)> {
        let (taken, kept) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|(_, _, target)| select(target));
        self.entries = kept;
        taken
    }

    fn restore(&mut self, mut batch: Vec<(TransactionId, ProjectionKind, MarkerTarget)>) {
        batch.append(&mut self.entries);
        self.entries = batch;
    }
}

impl TransactionJournal {
    /// Projections of commits on a standard (unprotected) installation defer
    /// their markers. Protected installations keep synchronous markers.
    pub(crate) fn set_defer_markers(&self, defer: bool) {
        self.defer_markers
            .store(defer, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn defers_markers(&self) -> bool {
        self.defer_markers
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Mark a storage projection appended (without fsync) to `wal`. The
    /// marker is written after `wal` is fsynced.
    pub(crate) fn mark_storage_projected_deferred(
        &self,
        transaction_id: TransactionId,
        target: MarkerTarget,
        wal: &Wal,
    ) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| {
            GaussError::WalUnavailable("transaction journal lock poisoned".to_string())
        })?;
        let segment = wal.active_segment();
        if inner
            .markers
            .syncs
            .get(&target)
            .is_none_or(|(current, _)| *current != segment)
        {
            let sync = Arc::new(wal.detach_sync()?);
            inner.markers.syncs.insert(target.clone(), (segment, sync));
        }
        self.mark_projected_locked(
            &mut inner,
            transaction_id,
            ProjectionKind::Storage,
            Some(target),
        )
    }

    /// Mark an audit projection appended without waiting for the audit fsync.
    pub(crate) fn mark_audit_projected_deferred(
        &self,
        transaction_id: TransactionId,
    ) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| {
            GaussError::WalUnavailable("transaction journal lock poisoned".to_string())
        })?;
        self.mark_projected_locked(
            &mut inner,
            transaction_id,
            ProjectionKind::Audit,
            Some(MarkerTarget::Audit),
        )
    }

    /// Make the deferred markers of every selected target durable: fsync each
    /// target, then append its markers and group-sync the journal.
    /// `sync_audit` must make every audit record appended so far durable; it
    /// runs only when the batch holds audit markers.
    pub(crate) fn persist_deferred_markers(
        &self,
        select: impl FnMut(&MarkerTarget) -> bool,
        sync_audit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let _gate = self.marker_gate.lock().map_err(|_| {
            GaussError::WalUnavailable("transaction journal marker lock poisoned".to_string())
        })?;
        let epoch = self.sync_epoch.load(std::sync::atomic::Ordering::Acquire);
        let (batch, syncs) = {
            let mut inner = self.inner.lock().map_err(|_| {
                GaussError::WalUnavailable("transaction journal lock poisoned".to_string())
            })?;
            let batch = inner.markers.take(select);
            let targets = batch
                .iter()
                .map(|(_, _, target)| target)
                .collect::<HashSet<_>>();
            let syncs = targets
                .iter()
                .filter_map(|target| {
                    inner
                        .markers
                        .syncs
                        .get(*target)
                        .map(|(_, sync)| Arc::clone(sync))
                })
                .collect::<Vec<_>>();
            let audit = targets.contains(&MarkerTarget::Audit);
            (batch, (syncs, audit))
        };
        if batch.is_empty() {
            return Ok(());
        }
        let (syncs, audit) = syncs;
        let synced = (|| -> Result<()> {
            crate::failpoint::check("projection.before_target_fsync")?;
            for sync in &syncs {
                sync.run().map_err(|error| {
                    GaussError::WalUnavailable(format!("WAL sync failed: {error}"))
                })?;
            }
            if audit {
                sync_audit()?;
            }
            crate::failpoint::check("projection.after_target_fsync")
        })();
        let mut inner = self.inner.lock().map_err(|_| {
            GaussError::WalUnavailable("transaction journal lock poisoned".to_string())
        })?;
        if epoch != self.sync_epoch.load(std::sync::atomic::Ordering::Acquire) {
            // A root swap replaced the journal; these markers name the old root.
            return Ok(());
        }
        if let Err(error) = synced {
            inner.markers.restore(batch);
            return Err(error);
        }
        let version = journal_version(&inner.state);
        let mut end = 0;
        for (transaction_id, kind, _) in &batch {
            end = inner.wal.append_no_sync(&WalEntry::TransactionProjection {
                projection: TransactionProjection {
                    version,
                    transaction_id: *transaction_id,
                    kind: *kind,
                },
            })?;
        }
        drop(inner);
        self.sync_decisions_through(end)?;
        let mut inner = self.inner.lock().map_err(|_| {
            GaussError::WalUnavailable("transaction journal lock poisoned".to_string())
        })?;
        if epoch != self.sync_epoch.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        for (transaction_id, kind, _) in &batch {
            inner.markers.keys.remove(&(*transaction_id, *kind));
        }
        for (transaction_id, _, _) in &batch {
            complete_if_durable(&mut inner, *transaction_id);
        }
        Ok(())
    }

    /// Barrier for a storage target about to lose WAL records (seal,
    /// checkpoint, reset, drop): its markers must be durable first, or
    /// recovery would re-project a mutation whose record is gone.
    pub(crate) fn persist_target_markers(&self, target: &MarkerTarget) -> Result<()> {
        self.persist_deferred_markers(|candidate| candidate == target, || Ok(()))
    }
}
