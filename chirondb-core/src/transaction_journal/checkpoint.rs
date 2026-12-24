//! Complete checkpoint scheduling. Legacy lookup caches bind to an unchanged
//! WAL prefix; explicit format 3 publishes its separate durable authority.
use super::*;
use crate::relational::disk_map::DiskMap;

const CHECKPOINT_INTERVAL: u64 = 8192;
/// Journal bytes a crash may leave for the next start to decode, once the
/// journal has been idle for a moment.
const CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;
/// About what one decision takes in the decision index. Publication reads the
/// whole index, so new journal bytes must at least match its size.
const INDEX_BYTES: u64 = 1024;
/// Name bytes a cached incarnation set may hold; it lives in the manifest.
pub(crate) const INCARNATION_CACHE_BYTES: usize = 32 * 1024;

/// The newest committed catalog change of every collection name among
/// decisions through `through`: all that catalog-incarnation recovery needs
/// from that prefix. Startup recomputes it from the newer decisions only.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogIncarnations {
    pub(crate) through: u64,
    /// `(name, commit_sequence, created)`.
    pub(crate) newest: Vec<(String, u64, bool)>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    decision_index_version: u16,
    installation_id: Option<uuid::Uuid>,
    prefix: crate::wal::WalPrefix,
    next_sequence: u64,
    max_committed_sequence: u64,
    committed_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    incarnations: Option<CatalogIncarnations>,
}

pub(super) fn recover(
    dir: &Path,
    installation_id: Option<uuid::Uuid>,
) -> Result<(JournalState, u64)> {
    let mut disk = DiskMap::new(dir)?;
    let cached = (|| -> Result<
        Option<(
            crate::relational::wal_decode::Owned<Checkpoint>,
            crate::wal::PrefixDigest,
        )>,
    > {
        let Some(cache): Option<crate::relational::wal_decode::Owned<Checkpoint>> =
            disk.load_checkpoint()?
        else {
            return Ok(None);
        };
        if cache.decision_index_version != decisions::INDEX_VERSION
            || cache.installation_id != installation_id
            || cache.max_committed_sequence > cache.next_sequence
            || cache.committed_count as u64 > cache.next_sequence
        {
            return Err(stale(dir));
        }
        let digest =
            Wal::verify_checkpoint_prefix(dir, &cache.prefix)?.ok_or_else(|| stale(dir))?;
        Ok(Some((cache, digest)))
    })();
    let cache = match cached {
        Ok(cache) => cache,
        Err(error @ GaussError::ResourceExhausted(_)) => return Err(error),
        Err(error) => {
            tracing::warn!(%error, "discarding derived decision checkpoint; validating full journal");
            metrics::counter!("chirondb_transaction_checkpoint_fallbacks_total").increment(1);
            disk = DiskMap::new(dir)?;
            None
        }
    };
    let mut state = JournalState {
        installation_id,
        decisions: Some(disk),
        ..JournalState::default()
    };
    if let Some((cache, digest)) = &cache {
        state.next_sequence = cache.next_sequence;
        state.max_committed_sequence = cache.max_committed_sequence;
        state.committed_count = cache.committed_count;
        state.checkpointed_sequence = cache.next_sequence;
        state.checkpointed_end = cache.prefix.end_lsn;
        state.prefix_digest = Some(digest.clone());
        state.completed_checkpoint_frontier = cache.max_committed_sequence;
        state.catalog_incarnations = cache
            .incarnations
            .clone()
            .filter(|cached| cached.through <= cache.max_committed_sequence);
    }
    let mut visit = |record: crate::relational::wal_decode::Owned<crate::wal::WalRecord>| {
        let lsn = record.lsn;
        record.consume(|record| apply_record(&mut state, lsn, record.entry))?;
        state.flush_completed(dir)
    };
    let stats = match cache {
        Some((_, digest)) => Wal::recover_journal_checkpoint_suffix(dir, &digest, &mut visit)?,
        None => Wal::recover_journal_from(dir, 0, &mut visit)?,
    };
    metrics::counter!("chirondb_transaction_recovery_decoded_records_total")
        .increment(stats.records);
    #[cfg(test)]
    {
        state.recovery_decoded_records = stats.records;
    }
    state.finish_recovery(dir)?;
    Ok((state, stats.end_lsn))
}

/// Whether a running server should publish a legacy checkpoint now.
fn due(state: &JournalState, end: u64) -> bool {
    let index = (state.committed_count as u64).saturating_mul(INDEX_BYTES);
    !state.authoritative
        && end.saturating_sub(state.checkpointed_end) >= CHECKPOINT_BYTES.max(index)
}

fn stale(dir: &Path) -> GaussError {
    GaussError::WalCorruption {
        path: dir.display().to_string(),
        message: "stale decision checkpoint".into(),
    }
}

impl TransactionJournal {
    /// Publish a checkpoint after enough new journal bytes, so that a start
    /// after a crash decodes only the rest. The hashing runs outside the
    /// journal lock; commits wait only for the publication.
    pub(crate) fn maintain_checkpoint(&self) -> Result<()> {
        let lock = || {
            self.inner
                .lock()
                .map_err(|_| GaussError::WalUnavailable("transaction journal lock poisoned".into()))
        };
        let epoch = self.sync_epoch.load(std::sync::atomic::Ordering::Acquire);
        let (from, end) = {
            let inner = lock()?;
            let end = inner.wal.len()?;
            if !due(&inner.state, end) {
                return Ok(());
            }
            (inner.state.prefix_digest.clone(), end)
        };
        let digest = Wal::digest_prefix(&self.dir, from.as_ref(), end)?;
        let mut inner = lock()?;
        if epoch != self.sync_epoch.load(std::sync::atomic::Ordering::Acquire) {
            // A root swap replaced the journal; this digest is of the old one.
            return Ok(());
        }
        inner.state.prefix_digest = Some(digest);
        let end = inner.wal.len()?;
        if !due(&inner.state, end) {
            return Ok(());
        }
        publish(&self.dir, &mut inner.state, end)
    }
}

pub(super) fn maintain(dir: &Path, inner: &mut JournalInner) -> Result<()> {
    if inner
        .state
        .next_sequence
        .saturating_sub(inner.state.checkpointed_sequence)
        < CHECKPOINT_INTERVAL
    {
        return Ok(());
    }
    publish(dir, &mut inner.state, inner.wal.len()?)
}

pub(super) fn publish(dir: &Path, state: &mut JournalState, end_lsn: u64) -> Result<()> {
    if state.authoritative {
        return authority::publish(dir, state, end_lsn);
    }
    if state.next_sequence == state.checkpointed_sequence && !state.incarnations_unpublished
        || state.next_sequence < 512
            && end_lsn.saturating_sub(state.checkpointed_end) < CHECKPOINT_BYTES
        || state.active_publications != 0
        || !state.unknown.is_empty()
        || state.pending_storage != 0
        || state.pending_audit != 0
        // A marker is not durable yet; do not write a partial index run.
        || state.completed.len() != state.prepares.len()
    {
        return Ok(());
    }
    state.flush_decisions(dir)?;
    let digest = Wal::digest_prefix(dir, state.prefix_digest.as_ref(), end_lsn)?;
    let cache = Checkpoint {
        decision_index_version: decisions::INDEX_VERSION,
        installation_id: state.installation_id,
        prefix: digest.prefix(),
        next_sequence: state.next_sequence,
        max_committed_sequence: state.max_committed_sequence,
        committed_count: state.committed_count,
        incarnations: state.catalog_incarnations.clone(),
    };
    state
        .decisions
        .as_mut()
        .expect("decision map")
        .publish_checkpoint(&cache)?;
    state.prefix_digest = Some(digest);
    state.checkpointed_end = end_lsn;
    state.checkpointed_sequence = state.next_sequence;
    state.incarnations_unpublished = false;
    // Publication required every decision evicted with both projections.
    state.completed_checkpoint_frontier = state.max_committed_sequence;
    Ok(())
}

#[cfg(test)]
mod tests;
