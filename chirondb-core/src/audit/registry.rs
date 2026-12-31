//! Rebuildable disk index over verified audit records. The live history is a
//! preadmitted 512-record delta plus up to [`PENDING`] full deltas not yet on
//! disk, which one flush outside the writer lock writes as a single run;
//! immutable cursor pins survive merges.
use super::*;
use crate::relational::{
    disk_map::{Cursor, DiskMap},
    wal_decode::{self, MetadataCharge, Owned},
};
use serde::Deserialize;

const DELTA: usize = 512;
/// Full deltas that may wait for disk at once, the running flush's included.
/// A cascading merge of large runs can outlast many deltas of appends; this
/// queue absorbs it instead of stalling every audited request, and appenders
/// wait only when it is full or its memory is not admitted.
const PENDING: usize = 32;
// Two was the old bound (one flushing, one filling) that stalled appends for
// a large merge's whole duration.
const _: () = assert!(PENDING * DELTA >= 16 * 1024);
/// Open intents tracked between checkpoints. More than this falls back to a
/// full orphan scan on the next open, so memory stays bounded.
pub(super) const OPEN_INTENTS: usize = 4096;
/// Slots admitted before any intent is open; more are admitted as needed.
const OPEN_INTENT_SLOTS: usize = 32;

type IntentDigest = [u8; 32];
fn intent_digest(id: &str) -> IntentDigest {
    Sha256::digest(id.as_bytes()).into()
}

/// Operation IDs with an open intent, as sorted digests. The writer holds
/// this for its lifetime, so its charge follows the number of intents open at
/// once instead of reserving [`OPEN_INTENTS`] slots from a small pool.
#[derive(Debug)]
struct OpenIntents {
    digests: Vec<IntentDigest>,
    // Last: the digests drop before their reservation.
    memory: MetadataCharge,
}
impl OpenIntents {
    fn new(memory: MetadataCharge) -> Result<Self> {
        let mut open = Self {
            digests: Vec::new(),
            memory,
        };
        if !open.grow(OPEN_INTENT_SLOTS)? {
            return Err(GaussError::ResourceExhausted(
                "audit open-intent allocation failed".into(),
            ));
        }
        Ok(open)
    }
    /// Admit the new storage while the old is still alive, then move. The
    /// first [`OPEN_INTENT_SLOTS`] are admitted like a request; more only
    /// while the pool stays at most a quarter full, because tracking merely
    /// speeds up the next open. `false`: the pool or allocator refused.
    fn grow(&mut self, slots: usize) -> Result<bool> {
        let bytes = |slots: usize| (slots * size_of::<IntentDigest>()) as u64;
        let held = bytes(self.digests.capacity());
        if slots <= OPEN_INTENT_SLOTS {
            self.memory.prepare(held + bytes(slots))?;
        } else if !self.memory.grow_while_idle(held + bytes(slots)) {
            return Ok(false);
        }
        let mut digests = Vec::new();
        if digests.try_reserve_exact(slots).is_err() {
            self.memory.reduce(held);
            return Ok(false);
        }
        // `insert` fills `capacity()` slots; only `slots` are charged.
        debug_assert_eq!(digests.capacity(), slots);
        digests.append(&mut self.digests);
        self.digests = digests;
        self.memory.reduce(bytes(slots));
        Ok(true)
    }
    /// Make room for one more intent. `false`: the set is full, or the pool
    /// or allocator refused to grow it. An explicit cancel stays an error; a
    /// passed deadline only stops tracking.
    fn reserve(&mut self) -> Result<bool> {
        let open = self.digests.len();
        if open >= OPEN_INTENTS {
            return Ok(false);
        }
        if open < self.digests.capacity() {
            return Ok(true);
        }
        match self.grow((open * 2).clamp(OPEN_INTENT_SLOTS, OPEN_INTENTS)) {
            Err(GaussError::ResourceExhausted(_)) => Ok(false),
            grown => grown,
        }
    }
    /// Never allocates; `false` when [`Self::reserve`] left no room.
    fn insert(&mut self, id: &str) -> bool {
        let digest = intent_digest(id);
        match self.digests.binary_search(&digest) {
            Ok(_) => true,
            Err(_) if self.digests.len() == self.digests.capacity() => false,
            Err(index) => {
                self.digests.insert(index, digest);
                true
            }
        }
    }
    fn contains(&self, id: &str) -> bool {
        !self.digests.is_empty() && self.digests.binary_search(&intent_digest(id)).is_ok()
    }
    fn remove(&mut self, id: &str) {
        if let Ok(index) = self.digests.binary_search(&intent_digest(id)) {
            self.digests.remove(index);
        }
        // A burst's slots go back once nothing is open. Freeing never
        // allocates; the next intent readmits the first slots.
        if self.digests.is_empty() && self.digests.capacity() > OPEN_INTENT_SLOTS {
            self.digests = Vec::new();
            self.memory.reduce(0);
        }
    }
}
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Terminal {
    pub(super) operation_id: String,
    pub(super) sequence: u64,
    pub(super) digest: [u8; 32],
}
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Intent {
    category: String,
    operation: String,
    operation_id: String,
    pub(super) sequence: u64,
    collection: Option<String>,
    context: AuditContext,
}
#[derive(Debug, Deserialize, Serialize)]
pub(super) enum Entry {
    Terminal(Terminal),
    Intent(Intent),
}
impl Entry {
    pub(super) fn key(&self) -> [u8; 41] {
        let (namespace, id, sequence) = match self {
            Self::Terminal(v) => (0, v.operation_id.as_str(), v.sequence),
            Self::Intent(v) => (1, v.operation_id.as_str(), v.sequence),
        };
        let mut key = [0; 41];
        key[..33].copy_from_slice(&prefix(namespace, id));
        key[33..].copy_from_slice(&(!sequence).to_be_bytes());
        key
    }
}
fn prefix(namespace: u8, id: &str) -> [u8; 33] {
    let mut key = [namespace; 33];
    key[1..].copy_from_slice(&Sha256::digest(id.as_bytes()));
    key
}

#[derive(Debug)]
pub(super) struct Registry {
    /// `None` only while a [`Flush`] owns the map outside the writer lock.
    pub(super) disk: Option<DiskMap>,
    delta: Vec<Owned<Entry>>,
    /// Full deltas not yet on disk, oldest first: those a running [`Flush`]
    /// writes (`disk` is `None`), deltas queued behind it, or a failed
    /// flush's batches that the next append retries before writing audit
    /// bytes. Lookups consult them like the delta.
    flushing: Vec<Arc<Vec<Owned<Entry>>>>,
    /// Preadmitted storage for the next delta, so a swap cannot allocate.
    spare: Vec<Owned<Entry>>,
    _memory: MetadataCharge,
    /// Delta storage beyond the two `_memory` admits: one per queued batch
    /// after the first.
    queued_memory: MetadataCharge,
    /// Operation IDs whose newest intent was installed after the last point
    /// where every older intent was known to be closed. `None`: unknown (no
    /// such point, more than [`OPEN_INTENTS`] open, or memory for them was
    /// refused), and orphan recovery must scan every recorded intent.
    open_intents: Option<OpenIntents>,
    /// Journal commit frontier whose audit terminals the verified checkpoint
    /// prefix holds; 0 without a checkpoint.
    pub(super) projected_through: u64,
    #[cfg(test)]
    pub(super) recovery_decoded_records: u64,
}
impl Registry {
    pub(super) fn recover(
        root: &Path,
        journal: Option<&crate::transaction_journal::TransactionJournal>,
    ) -> Result<(Self, String, u64)> {
        let mut memory = MetadataCharge::default();
        // Two deltas: the active one and one being flushed outside the lock.
        memory.prepare((std::mem::size_of::<Owned<Entry>>() * DELTA * 2) as u64 + 4096)?;
        let (mut delta, mut spare) = (Vec::new(), Vec::new());
        for buffer in [&mut delta, &mut spare] {
            buffer
                .try_reserve_exact(DELTA)
                .map_err(|_| invalid("audit registry allocation failed"))?;
        }
        let path = audit_log_path(root);
        let queued_memory = memory.empty_in_same_pool();
        // Optional tracking: refused memory only means a full orphan scan.
        let open_intents = OpenIntents::new(memory.empty_in_same_pool()).ok();
        let mut registry = Self {
            // Rebuilt from the verified log on every start: scratch, not fsynced.
            disk: Some(DiskMap::scratch(path.parent().expect("audit parent"))?),
            delta,
            flushing: Vec::new(),
            spare,
            _memory: memory,
            queued_memory,
            open_intents,
            projected_through: 0,
            #[cfg(test)]
            recovery_decoded_records: 0,
        };
        let authority = journal
            .map(|journal| journal.storage_projection_authority())
            .transpose()?
            .flatten();
        let cached = checkpoint::recover(&mut registry, root, journal)?;
        if let Some(c) = cached.as_deref() {
            // Trust the frontier only for the same journal history.
            if c.projected_through != 0
                && let Some(journal) = journal
                && c.projected_id.is_some()
                && journal.committed_decision_at(c.projected_through)? == c.projected_id
            {
                registry.projected_through = c.projected_through;
            }
            if !c.intents_closed {
                registry.open_intents = None;
            }
        } else {
            registry.open_intents = None;
        }
        let mut decoded = 0_u64;
        let (hash, sequence) =
            scan_verified_from(root, None, cached.as_deref(), |value, sequence| {
                if let Some(entry) = registry.prepare(value, sequence)? {
                    if let Entry::Terminal(terminal) = &*entry {
                        validate(authority, terminal)?;
                    }
                    registry.install(entry)?;
                }
                decoded += 1;
                Ok(())
            })?;
        registry.flush()?;
        metrics::counter!("chirondb_audit_recovery_decoded_records_total").increment(decoded);
        #[cfg(test)]
        {
            registry.recovery_decoded_records = decoded;
        }
        Ok((registry, hash, sequence))
    }

    pub(super) fn prepare(&mut self, value: &Value, sequence: u64) -> Result<Option<Owned<Entry>>> {
        self.flush_if_full()?;
        let Some(id) = value.get("operation_id").and_then(Value::as_str) else {
            return Ok(None);
        };
        // The registry finds the terminal of an intent or of a committed
        // transaction. An access event has neither: its ID is new and no one
        // looks it up. While the open intents are unknown, keep every entry.
        let field = |name| value.get(name).and_then(Value::as_str).unwrap_or_default();
        if (super::is_successful_access(field("category"), field("outcome"))
            || super::is_load_shed(field("category"), field("outcome")))
            && let Some(open) = &self.open_intents
            && !open.contains(id)
        {
            return Ok(None);
        }
        // Persistent registry metadata belongs to the writer's captured pool;
        // a request's transient decode/admission owner must not outlive its
        // failed operation. Both pools are the same aggregate in production.
        let mut memory = self._memory.empty_in_same_pool();
        let entry = if value.get("outcome").and_then(Value::as_str) == Some("intent") {
            let category = value["category"].as_str().unwrap_or("mutation");
            let operation = value["operation"].as_str().unwrap_or("unknown");
            let collection = value["collection"].as_str();
            let principal = value["principal_id"].as_str().unwrap_or("unknown");
            let tenant = value["tenant_id"].as_str();
            let transport = value["transport"].as_str().unwrap_or("unknown");
            let request = value["request_id"].as_str();
            let bytes = [
                category.len(),
                operation.len(),
                id.len(),
                principal.len(),
                transport.len(),
                collection.map_or(0, str::len),
                tenant.map_or(0, str::len),
                request.map_or(0, str::len),
            ]
            .into_iter()
            .try_fold(1024_u64, |total, bytes| total.checked_add(bytes as u64))
            .ok_or_else(|| invalid("audit registry metadata overflow"))?;
            memory.prepare(bytes)?;
            // Grow before the durable append; installation cannot.
            if let Some(open) = &mut self.open_intents
                && !open.reserve()?
            {
                self.forget_open_intents();
            }
            Entry::Intent(Intent {
                category: category.into(),
                operation: operation.into(),
                operation_id: id.into(),
                sequence,
                collection: collection.map(str::to_owned),
                context: AuditContext {
                    principal_id: principal.into(),
                    tenant_id: tenant.map(str::to_owned),
                    transport: transport.into(),
                    request_id: request.map(str::to_owned),
                },
            })
        } else {
            memory.prepare(id.len() as u64 + 1024)?;
            Entry::Terminal(Terminal {
                operation_id: id.into(),
                sequence,
                digest: binding::actual(value)?,
            })
        };
        let entry = Owned::from_parts(entry, memory.into_reservation());
        Ok(Some(entry))
    }
    /// A failed out-of-lock flush, or a full delta that could not start one,
    /// is written synchronously before the next durable append, exactly as
    /// before: on failure the append is refused with no audit bytes written.
    fn flush_if_full(&mut self) -> Result<()> {
        if self.disk.is_none() {
            // The writer waits for a running flush while the delta is full.
            if self.delta.len() == DELTA {
                return Err(invalid("audit registry delta is full"));
            }
            return Ok(());
        }
        if !self.flushing.is_empty() || self.delta.len() == DELTA {
            self.flush()?;
        }
        Ok(())
    }
    pub(super) fn install(&mut self, entry: Owned<Entry>) -> Result<()> {
        // prepare() flushed before the durable append; installation cannot grow.
        if self.delta.len() == DELTA {
            return Err(invalid("audit registry delta is full"));
        }
        if let Some(open) = &mut self.open_intents {
            match &*entry {
                Entry::Intent(value) => {
                    if !open.insert(&value.operation_id) {
                        self.forget_open_intents();
                    }
                }
                Entry::Terminal(value) => open.remove(&value.operation_id),
            }
        }
        self.delta.push(entry);
        Ok(())
    }
    /// Every recorded intent is closed: none was left open since the last
    /// closed point. A checkpoint carrying this skips the full orphan scan.
    pub(super) fn intents_closed(&self) -> bool {
        self.open_intents
            .as_ref()
            .is_some_and(|open| open.digests.is_empty())
    }
    /// Stop tracking until orphan recovery establishes the next closed point.
    fn forget_open_intents(&mut self) {
        if let Some(open) = self.open_intents.take() {
            metrics::counter!("chirondb_audit_open_intent_tracking_stopped_total").increment(1);
            tracing::warn!(
                open = open.digests.len(),
                "audit open-intent tracking stopped; the next orphan recovery scans every intent"
            );
        }
    }
    /// The disk map is owned by a running [`Flush`].
    pub(super) fn flush_running(&self) -> bool {
        self.disk.is_none()
    }
    /// Room for the next entry. While a flush runs, a full delta queues
    /// behind it; `false` is backpressure: the queue is full or its memory
    /// was refused, and the appender waits instead of growing memory.
    pub(super) fn make_room(&mut self) -> bool {
        !self.flush_running() || self.delta.len() < DELTA || self.queue_full_delta()
    }
    /// Move the full delta behind the batches not yet on disk and continue
    /// in admitted storage. `false` leaves everything unchanged.
    fn queue_full_delta(&mut self) -> bool {
        // [1] Bound the queue and admit the storage the next delta needs.
        if self.flushing.len() >= PENDING {
            return false;
        }
        let slot = (std::mem::size_of::<Owned<Entry>>() * DELTA) as u64;
        let before = slot * self.flushing.len().saturating_sub(1) as u64;
        if self
            .queued_memory
            .prepare(slot * self.flushing.len() as u64)
            .is_err()
        {
            return false;
        }
        if self.spare.capacity() < DELTA && self.spare.try_reserve_exact(DELTA).is_err() {
            self.queued_memory.reduce(before);
            return false;
        }
        // [2] Swap: the full delta keeps its storage in the queue.
        let full = std::mem::replace(&mut self.delta, std::mem::take(&mut self.spare));
        self.flushing.push(Arc::new(full));
        true
    }
    pub(super) fn disk(&self) -> Result<&DiskMap> {
        self.disk.as_ref().ok_or_else(flush_in_progress)
    }
    pub(super) fn disk_mut(&mut self) -> Result<&mut DiskMap> {
        self.disk.as_mut().ok_or_else(flush_in_progress)
    }
    /// Synchronously write every entry not yet on disk.
    pub(super) fn flush(&mut self) -> Result<()> {
        let entries = self.flushing.iter().flat_map(|batch| batch.iter());
        insert(
            self.disk.as_mut().ok_or_else(flush_in_progress)?,
            entries.chain(&self.delta),
        )?;
        self.retire_flushed(self.flushing.len());
        self.delta.clear();
        Ok(())
    }
    /// Hand every full delta not yet on disk and the disk map to one
    /// out-of-lock flush. Appends continue into the preadmitted spare delta
    /// meanwhile. With the map present, the queue holds only a failed
    /// flush's batches, which prepare() already retried synchronously.
    pub(super) fn start_flush(&mut self) -> Option<Flush> {
        self.disk.as_ref()?;
        // Normally preadmitted; if not, prepare() flushes synchronously.
        if self.delta.len() == DELTA {
            self.queue_full_delta();
        }
        if self.flushing.is_empty() {
            return None;
        }
        Some(Flush {
            disk: self.disk.take()?,
            batches: self.flushing.clone(),
        })
    }
    /// Return the disk map. Failed batches stay visible and pending.
    pub(super) fn finish_flush(&mut self, flush: Flush, result: Result<()>) -> Result<()> {
        let Flush { disk, batches } = flush;
        let written = batches.len();
        drop(batches);
        self.disk = Some(disk);
        if result.is_ok() {
            self.retire_flushed(written);
        }
        result
    }
    /// Drop the oldest `count` batches, now on disk. Once the queue is empty
    /// one of their buffers becomes the spare delta again.
    fn retire_flushed(&mut self, count: usize) {
        let mut recycled = None;
        for batch in self.flushing.drain(..count) {
            if recycled.is_none()
                && let Ok(mut batch) = Arc::try_unwrap(batch)
            {
                batch.clear();
                recycled = Some(batch);
            }
        }
        if self.flushing.is_empty()
            && let Some(batch) = recycled
            && self.spare.capacity() < batch.capacity()
        {
            self.spare = batch;
        }
        let slot = (std::mem::size_of::<Owned<Entry>>() * DELTA) as u64;
        self.queued_memory
            .reduce(slot * self.flushing.len().saturating_sub(1) as u64);
    }
    /// Newest first: active delta, then the batches not yet on disk.
    pub(super) fn memory_terminal(&self, id: &str) -> Result<Option<Owned<Terminal>>> {
        let flushing = self
            .flushing
            .iter()
            .rev()
            .flat_map(|batch| batch.iter().rev());
        for entry in self.delta.iter().rev().chain(flushing) {
            if let Entry::Terminal(value) = &**entry
                && value.operation_id == id
            {
                return wal_decode::copy(value).map(Some);
            }
        }
        Ok(None)
    }
    /// Callers wait until no flush is running, so no entry is ever invisible.
    pub(super) fn terminal(&self, id: &str) -> Result<Option<Owned<Terminal>>> {
        if let Some(value) = self.memory_terminal(id)? {
            return Ok(Some(value));
        }
        let mut cursor = self.disk()?.prefix_cursor(&prefix(0, id))?;
        let Some(record) = cursor.next().transpose()? else {
            return Ok(None);
        };
        record
            .decode::<Entry>()?
            .try_map(|entry| match entry {
                Entry::Terminal(value)
                    if value.operation_id == id
                        && record.key()[33..] == (!value.sequence).to_be_bytes() =>
                {
                    Ok(value)
                }
                _ => Err(invalid("audit registry terminal binding changed")),
            })
            .map(Some)
    }
    pub(super) fn orphan_cursor(&mut self) -> Result<Cursor> {
        self.flush()?;
        self.disk()?.prefix_cursor(&[1])
    }
}

/// Full deltas being written to disk as one run without the writer lock.
/// Only the thread holding it touches the map until [`Registry::finish_flush`].
#[derive(Debug)]
pub(super) struct Flush {
    disk: DiskMap,
    batches: Vec<Arc<Vec<Owned<Entry>>>>,
}
impl Flush {
    pub(super) fn run(&mut self) -> Result<()> {
        insert(
            &mut self.disk,
            self.batches.iter().flat_map(|batch| batch.iter()),
        )
    }
}

fn insert<'e>(
    disk: &mut DiskMap,
    entries: impl IntoIterator<Item = &'e Owned<Entry>>,
) -> Result<()> {
    disk.insert_batch(|batch| {
        for entry in entries {
            batch.insert(&entry.key(), &**entry)?;
        }
        Ok(())
    })
}

fn flush_in_progress() -> GaussError {
    invalid("audit registry flush in progress")
}

pub(super) fn validate(
    journal: Option<&crate::transaction_journal::TransactionJournal>,
    terminal: &Terminal,
) -> Result<()> {
    if let Some(journal) = journal
        && let Ok(id) = terminal.operation_id.parse()
    {
        journal.validate_audit_projection(id, terminal.digest)?;
    }
    Ok(())
}

pub(super) fn recover_orphans(writer: &AuditWriter) -> Result<()> {
    // With a known open set, every other recorded intent is closed: only
    // these can be orphans. Otherwise scan every recorded intent.
    // Taking the set leaves it unknown until this recovery completes.
    let (candidates, mut full) = {
        let mut state = writer.idle_registry()?;
        match state.registry.open_intents.take() {
            Some(open) => {
                state.registry.flush()?;
                (Some(open), None)
            }
            None => (None, Some(state.registry.orphan_cursor()?)),
        }
    };
    let mut candidates = candidates.iter().flat_map(|open| &open.digests);
    let mut next_cursor = |full: &mut Option<Cursor>| -> Result<Option<Cursor>> {
        if let Some(cursor) = full.take() {
            return Ok(Some(cursor));
        }
        let Some(digest) = candidates.next() else {
            return Ok(None);
        };
        let mut key = [1_u8; 33];
        key[1..].copy_from_slice(digest);
        Ok(Some(
            writer
                .idle_registry()?
                .registry
                .disk()?
                .prefix_cursor(&key)?,
        ))
    };
    let mut previous: Option<[u8; 33]> = None;
    while let Some(mut cursor) = next_cursor(&mut full)? {
        for record in &mut cursor {
            let record = record?;
            let key: [u8; 33] = record.key()[..33]
                .try_into()
                .map_err(|_| invalid("audit registry intent key"))?;
            if previous == Some(key) {
                continue;
            }
            previous = Some(key);
            let intent = record.decode::<Entry>()?.try_map(|entry| match entry {
                Entry::Intent(value)
                    if prefix(1, &value.operation_id) == key
                        && record.key()[33..] == (!value.sequence).to_be_bytes() =>
                {
                    Ok(value)
                }
                _ => Err(invalid("audit registry intent binding changed")),
            })?;
            if writer
                .idle_registry()?
                .registry
                .terminal(&intent.operation_id)?
                .is_some()
            {
                continue;
            }
            writer.append(
                &intent.category,
                &intent.operation,
                &intent.operation_id,
                "interrupted",
                intent.collection.as_deref(),
                &intent.context,
                Some("process_interrupted"),
                Value::Null,
                true,
                false,
            )?;
        }
    }
    // Every recorded intent now has a terminal (or a newer terminal for its
    // operation, which orphan recovery has always accepted as closed).
    let mut state = writer.idle_registry()?;
    let memory = state.registry._memory.empty_in_same_pool();
    state.registry.open_intents = OpenIntents::new(memory).ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(registry: &mut Registry, id: &str, outcome: &str, sequence: u64) {
        registry.flush_if_full().unwrap();
        let entry = if outcome == "intent" {
            let value = serde_json::json!({"operation_id": id, "outcome": outcome});
            registry.prepare(&value, sequence).unwrap().unwrap()
        } else {
            Owned::from_parts(
                Entry::Terminal(Terminal {
                    operation_id: id.into(),
                    sequence,
                    digest: [0; 32],
                }),
                MetadataCharge::default().into_reservation(),
            )
        };
        registry.install(entry).unwrap();
    }
    fn tracking(root: &Path) -> Registry {
        let (mut registry, _, _) = Registry::recover(root, None).unwrap();
        // Without a checkpoint nothing is known about older intents.
        assert!(!registry.intents_closed());
        let memory = registry._memory.empty_in_same_pool();
        registry.open_intents = Some(OpenIntents::new(memory).unwrap());
        registry
    }

    #[test]
    fn open_intent_set_tracks_terminals_and_degrades_to_unknown_when_full() {
        let _isolated = crate::failpoint::isolate_from_env_failpoints();
        let root = tempfile::tempdir().unwrap();
        // Its own idle pool: growth past the first slots needs one.
        crate::relational::wal_decode::with_test_storage_pool(64 * 1024 * 1024, |_| {
            let mut registry = tracking(root.path());
            assert!(registry.intents_closed());
            record(&mut registry, "a", "intent", 1);
            assert!(!registry.intents_closed());
            record(&mut registry, "a", "success", 2);
            assert!(registry.intents_closed());
            let full = OPEN_INTENTS as u64;
            for index in 0..full {
                record(&mut registry, &format!("op-{index}"), "intent", 3 + index);
            }
            // Full, not overflowed: every one is tracked, and closing all of
            // them in another order leaves nothing open.
            let open = registry.open_intents.as_ref().unwrap();
            assert_eq!(open.digests.len(), OPEN_INTENTS);
            for index in (0..full).rev() {
                assert!(!registry.intents_closed());
                let sequence = 3 + full + index;
                record(&mut registry, &format!("op-{index}"), "success", sequence);
            }
            assert!(registry.intents_closed());
            for index in 0..=full {
                let sequence = 3 + 2 * full + index;
                record(&mut registry, &format!("re-{index}"), "intent", sequence);
            }
            assert!(registry.open_intents.is_none());
            record(&mut registry, "re-0", "success", 4 * full);
            assert!(!registry.intents_closed());
        });
    }

    /// Tracking only speeds up the next open: when the pool cannot admit more
    /// of it, the audited intent still goes through and the set is unknown.
    #[test]
    fn refused_open_intent_growth_never_refuses_the_audited_intent() {
        let _isolated = crate::failpoint::isolate_from_env_failpoints();
        let root = tempfile::tempdir().unwrap();
        let capacity = 4 * 1024 * 1024;
        crate::relational::wal_decode::with_test_storage_pool(capacity, |used| {
            let mut registry = tracking(root.path());
            for index in 0..OPEN_INTENT_SLOTS as u64 {
                record(&mut registry, &format!("op-{index}"), "intent", 1 + index);
            }
            assert!(registry.open_intents.is_some());
            // Room for one more entry (about 1.1 KiB), not for 64 slots.
            let mut pressure = MetadataCharge::default();
            pressure.prepare(capacity - used() - 1700).unwrap();
            record(&mut registry, "one-more", "intent", 100);
            assert!(registry.open_intents.is_none());
            assert!(!registry.intents_closed());
            drop(pressure);
            drop(registry);
            assert_eq!(used(), 0);
        });
    }

    fn tracked_slots(registry: &Registry) -> (usize, u64) {
        let open = registry.open_intents.as_ref().unwrap();
        (open.digests.capacity(), open.memory.bytes())
    }

    /// Every slot is charged as it grows, and a burst's extra slots go back
    /// to the pool once nothing is open.
    #[test]
    fn open_intent_growth_charges_its_slots_and_returns_them_after_a_burst() {
        let _isolated = crate::failpoint::isolate_from_env_failpoints();
        let root = tempfile::tempdir().unwrap();
        let slot = size_of::<IntentDigest>() as u64;
        crate::relational::wal_decode::with_test_storage_pool(64 * 1024 * 1024, |_| {
            let mut registry = tracking(root.path());
            assert_eq!(tracked_slots(&registry), (32, 32 * slot));
            for index in 0..65 {
                record(&mut registry, &format!("op-{index}"), "intent", 1 + index);
            }
            assert_eq!(tracked_slots(&registry), (128, 128 * slot));
            for index in 0..65 {
                record(
                    &mut registry,
                    &format!("op-{index}"),
                    "success",
                    100 + index,
                );
            }
            assert!(registry.intents_closed());
            assert_eq!(tracked_slots(&registry), (0, 0));
            record(&mut registry, "again", "intent", 200);
            assert_eq!(tracked_slots(&registry), (32, 32 * slot));
        });
    }

    /// Past the first slots, tracking only speeds up the next open, so it
    /// grows only in an idle pool and never takes memory a request needs.
    #[test]
    fn open_intent_growth_stays_out_of_a_busy_pool() {
        let _isolated = crate::failpoint::isolate_from_env_failpoints();
        let root = tempfile::tempdir().unwrap();
        let capacity = 4 * 1024 * 1024;
        crate::relational::wal_decode::with_test_storage_pool(capacity, |used| {
            let mut registry = tracking(root.path());
            for index in 0..OPEN_INTENT_SLOTS as u64 {
                record(&mut registry, &format!("op-{index}"), "intent", 1 + index);
            }
            // A quarter full: plenty of room left, but none of it for tracking.
            let mut busy = MetadataCharge::default();
            busy.prepare(capacity / 4 - used()).unwrap();
            record(&mut registry, "one-more", "intent", 100);
            assert!(registry.open_intents.is_none());
            drop(busy);
            drop(registry);
            assert_eq!(used(), 0);
        });
    }

    /// An idle writer holds its whole footprint for the process lifetime, so
    /// a small profile's storage pool must not pay for intents nobody opened.
    #[test]
    fn idle_writer_charges_small_storage_pools_only_its_deltas() {
        let _isolated = crate::failpoint::isolate_from_env_failpoints();
        let root = tempfile::tempdir().unwrap();
        // The storage pool of an 8 MiB SQL pool.
        crate::relational::wal_decode::with_test_storage_pool(4 * 1024 * 1024, |used| {
            let writer = AuditWriter::open(root.path()).unwrap();
            let deltas = (std::mem::size_of::<Owned<Entry>>() * DELTA * 2) as u64;
            assert!(
                used() <= deltas + 16 * 1024,
                "idle audit writer holds {} bytes, its deltas are {deltas}",
                used()
            );
            drop(writer);
            assert_eq!(used(), 0);
        });
    }

    /// With unknown open intents even an access event takes an entry, so the
    /// tests can fill the registry with records that do not wait for a sync.
    #[cfg(feature = "fault-injection")]
    fn keep_access_entries(writer: &AuditWriter) {
        writer.state.lock().unwrap().registry.open_intents = None;
    }

    #[test]
    fn historical_registry_uses_bounded_delta_and_releases_runs_and_admission() {
        let root = tempfile::tempdir().unwrap();
        let ids: Vec<_> = (0..2050)
            .map(|_| crate::transaction_journal::TransactionId::new())
            .collect();
        let audit = crate::transaction_journal::TransactionAudit::mutation(
            "insert",
            None,
            &AuditContext::embedded(),
            Value::Null,
        );
        crate::relational::wal_decode::with_test_storage_pool(2 * 1024 * 1024, |used| {
            let writer = AuditWriter::open(root.path()).unwrap();
            for id in &ids {
                writer.project_committed_transaction(*id, &audit).unwrap();
                assert!(writer.state.lock().unwrap().registry.delta.len() <= DELTA);
            }
            for id in [ids[0], ids[511], ids[512], ids[2049]] {
                assert!(writer.has_durable_transaction_projection(id).unwrap());
            }
            writer.flush_and_shutdown().unwrap();
            drop(writer);
            assert_eq!(used(), 0);
            assert_eq!(fs::read_dir(root.path().join("audit")).unwrap().count(), 1);
            let writer = AuditWriter::open(root.path()).unwrap();
            assert!(writer.state.lock().unwrap().registry.delta.is_empty());
            for id in &ids {
                writer.project_committed_transaction(*id, &audit).unwrap();
            }
            assert_eq!(writer.state.lock().unwrap().sequence, ids.len() as u64);
            drop(writer);
            assert_eq!(used(), 0);
            assert_eq!(fs::read_dir(root.path().join("audit")).unwrap().count(), 1);
        });
    }
    #[cfg(feature = "fault-injection")]
    fn grouped_read(context: &AuditContext) -> AuditEvent<'_> {
        AuditEvent {
            category: "access",
            operation: "search",
            outcome: "authorized",
            collection: Some("docs"),
            context,
            error_code: None,
            details: Value::Null,
            durable: false,
        }
    }

    /// Liveness only: how long the system may take to REACH a state (pause
    /// reached, setup finished) on slow, CPU-limited storage.
    #[cfg(feature = "fault-injection")]
    const LIVENESS: Duration = Duration::from_secs(300);
    /// While a flush is held at its failpoint it cannot finish, so an
    /// operation that completes within any bound did not wait for it. The
    /// bound only stops a regression from hanging the suite.
    #[cfg(feature = "fault-injection")]
    const NOT_BLOCKED: Duration = Duration::from_secs(60);
    /// Evidence that an operation waits: it is still pending this long after
    /// it started, with the flush held, and completes only after release.
    #[cfg(feature = "fault-injection")]
    const HELD: Duration = Duration::from_secs(2);

    #[cfg(feature = "fault-injection")]
    fn wait_for(marker: &Path) -> bool {
        let deadline = Instant::now() + LIVENESS;
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        marker.exists()
    }

    /// A full delta's merge, segment write and fsync must not run under the
    /// writer lock: a concurrent grouped read appends and acknowledges while
    /// the flush is paused at its storage boundary.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn registry_flush_does_not_block_grouped_read_appends() {
        let root = tempfile::tempdir().unwrap();
        let writer = AuditWriter::open(root.path()).unwrap();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        keep_access_entries(&writer);
        let marker = root.path().join("marker");
        let release = root.path().join("release");
        let _env = crate::failpoint::test_env(
            "pause:transaction_decisions.before_publish",
            &marker,
            &release,
        );
        // DELTA + 1 records fill one delta and start its flush, whether the
        // flush begins at the filling record or at the one that follows it.
        let filler = {
            let writer = Arc::clone(&writer);
            std::thread::spawn(move || {
                let context = AuditContext::embedded();
                for _ in 0..=DELTA {
                    writer.record(grouped_read(&context)).unwrap();
                }
            })
        };
        let paused = wait_for(&marker);
        let (send, receive) = std::sync::mpsc::channel();
        let reader = {
            let writer = Arc::clone(&writer);
            std::thread::spawn(move || {
                let context = AuditContext::embedded();
                let acknowledged = writer
                    .record_deferred(grouped_read(&context))
                    .and_then(AuditReceipt::acknowledge_read);
                send.send(acknowledged).unwrap();
            })
        };
        let appended = receive.recv_timeout(NOT_BLOCKED);
        // Release before asserting so a regression cannot strand the flush.
        std::fs::write(&release, b"continue").unwrap();
        filler.join().unwrap();
        reader.join().unwrap();
        assert!(paused, "registry flush did not reach its storage boundary");
        appended
            .expect("a grouped read append must not wait for a registry flush")
            .unwrap();
        writer.flush_and_shutdown().unwrap();
        assert_eq!(writer.state.lock().unwrap().sequence, DELTA as u64 + 2);
        verify_hash_chain(root.path()).unwrap();
    }

    #[cfg(feature = "fault-injection")]
    fn mutation_audit() -> crate::transaction_journal::TransactionAudit {
        crate::transaction_journal::TransactionAudit::mutation(
            "insert",
            None,
            &AuditContext::embedded(),
            Value::Null,
        )
    }

    /// The authoritative crash image: the audit log alone. Registry runs are
    /// scratch and are rebuilt from it.
    #[cfg(feature = "fault-injection")]
    fn crash_image(from: &Path) -> tempfile::TempDir {
        let image = tempfile::tempdir().unwrap();
        fs::create_dir_all(audit_log_path(image.path()).parent().unwrap()).unwrap();
        fs::copy(audit_log_path(from), audit_log_path(image.path())).unwrap();
        image
    }

    /// Fill one delta with projections while paying two fsyncs, not one per
    /// record: all but the last append deferred, one barrier syncs them, and
    /// the last is a durable projection that fills the delta and triggers the
    /// out-of-lock flush. The registry entries are identical either way.
    #[cfg(feature = "fault-injection")]
    fn fill_with_projections(
        writer: &AuditWriter,
        ids: &[crate::transaction_journal::TransactionId],
    ) {
        let (last, rest) = ids.split_last().unwrap();
        for id in rest {
            writer
                .project_committed_transaction_deferred(*id, &mutation_audit())
                .unwrap();
        }
        writer.sync_appended().unwrap();
        writer
            .project_committed_transaction(*last, &mutation_audit())
            .unwrap();
    }

    /// Run `work` on a thread; `Some` if it finished within `limit`.
    #[cfg(feature = "fault-injection")]
    fn within<T: Send + 'static>(
        limit: Duration,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> (Option<T>, std::sync::mpsc::Receiver<T>, JoinHandle<()>) {
        let (send, receive) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = send.send(work());
        });
        (receive.recv_timeout(limit).ok(), receive, handle)
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn flushing_entries_stay_visible_to_dedupe_and_lookup_during_flush() {
        let root = tempfile::tempdir().unwrap();
        let writer = AuditWriter::open(root.path()).unwrap();
        let ids: Vec<_> = (0..DELTA)
            .map(|_| crate::transaction_journal::TransactionId::new())
            .collect();
        let marker = root.path().join("marker");
        let release = root.path().join("release");
        let env = crate::failpoint::test_env(
            "pause:transaction_decisions.before_publish",
            &marker,
            &release,
        );
        // The DELTA-th durable projection fills the delta and, after its
        // append released the writer lock, pauses inside the registry flush.
        let filler = {
            let (writer, ids) = (Arc::clone(&writer), ids.clone());
            std::thread::spawn(move || fill_with_projections(&writer, &ids))
        };
        let paused = wait_for(&marker);
        let limit = NOT_BLOCKED;
        let observed = {
            let writer = Arc::clone(&writer);
            within(limit, move || {
                let state = writer.state.lock().unwrap();
                (
                    state.registry.flush_running(),
                    state.registry.delta.len(),
                    state
                        .registry
                        .flushing
                        .iter()
                        .map(|batch| batch.len())
                        .sum::<usize>(),
                    state.sequence,
                )
            })
        };
        let image = crash_image(root.path());
        let (first, last) = (ids[0], ids[DELTA - 1]);
        let present = {
            let writer = Arc::clone(&writer);
            within(limit, move || {
                (
                    writer.has_durable_transaction_projection(first).unwrap(),
                    writer.has_durable_transaction_projection(last).unwrap(),
                )
            })
        };
        let retried = {
            let writer = Arc::clone(&writer);
            within(limit, move || {
                writer.project_committed_transaction(first, &mutation_audit())
            })
        };
        let changed = {
            let writer = Arc::clone(&writer);
            within(limit, move || {
                let changed = crate::transaction_journal::TransactionAudit::mutation(
                    "delete",
                    None,
                    &AuditContext::embedded(),
                    Value::Null,
                );
                writer.project_committed_transaction(first, &changed)
            })
        };
        let sequence_during = {
            let writer = Arc::clone(&writer);
            within(limit, move || writer.state.lock().unwrap().sequence)
        };
        // An ID that is not in memory cannot be declared absent until the
        // disk map is back: the lookup waits rather than missing an entry.
        let absent_id = crate::transaction_journal::TransactionId::new();
        let (absent_early, absent_late, absent_thread) = {
            let writer = Arc::clone(&writer);
            within(HELD, move || {
                writer.has_durable_transaction_projection(absent_id)
            })
        };
        // Still held: the flush never moved past its failpoint meanwhile.
        let still_paused =
            !release.exists() && writer.state.lock().unwrap().registry.flush_running();
        std::fs::write(&release, b"continue").unwrap();
        filler.join().unwrap();
        for handle in [
            observed.2,
            present.2,
            retried.2,
            changed.2,
            sequence_during.2,
        ] {
            handle.join().unwrap();
        }
        absent_thread.join().unwrap();
        assert!(paused, "registry flush did not reach its storage boundary");
        assert_eq!(
            observed
                .0
                .expect("state lock must be free during the flush"),
            (true, 0, DELTA, DELTA as u64)
        );
        assert_eq!(
            present.0.expect("in-memory lookup during flush"),
            (true, true)
        );
        retried
            .0
            .expect("dedupe of a flushing entry must not wait for the flush")
            .unwrap();
        let error = changed
            .0
            .expect("changed-semantics check during flush")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("changed its committed semantics"),
            "{error}"
        );
        assert_eq!(sequence_during.0.unwrap(), DELTA as u64, "dedupe appended");
        assert!(
            absent_early.is_none(),
            "absence decided without the disk map"
        );
        assert!(still_paused, "flush finished before the absence check");
        assert!(!absent_late.recv().unwrap().unwrap());
        {
            let state = writer.state.lock().unwrap();
            assert!(!state.registry.flush_running());
            assert!(state.registry.flushing.is_empty());
            assert!(state.registry.delta.is_empty());
        }
        for id in &ids {
            assert!(writer.has_durable_transaction_projection(*id).unwrap());
        }
        drop(env);
        writer.flush_and_shutdown().unwrap();
        drop(writer);
        verify_hash_chain(root.path()).unwrap();
        // A crash during the flush loses only scratch: the image recovers
        // every terminal from the audit log and keeps one chain.
        for root in [root.path(), image.path()] {
            verify_hash_chain(root).unwrap();
            let writer = AuditWriter::open(root).unwrap();
            assert_eq!(writer.state.lock().unwrap().sequence, DELTA as u64);
            for id in &ids {
                assert!(writer.has_durable_transaction_projection(*id).unwrap());
            }
            writer
                .project_committed_transaction(ids[0], &mutation_audit())
                .unwrap();
            assert_eq!(writer.state.lock().unwrap().sequence, DELTA as u64);
        }
    }

    /// Full deltas queue behind a running flush up to `PENDING` batches not
    /// yet on disk; only then does an appender wait, before taking a chain
    /// position. The flushing thread then writes every queued batch.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn full_deltas_queue_behind_the_running_flush_up_to_the_bound() {
        let root = tempfile::tempdir().unwrap();
        let writer = AuditWriter::open(root.path()).unwrap();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        keep_access_entries(&writer);
        let marker = root.path().join("marker");
        let release = root.path().join("release");
        let env = crate::failpoint::test_env(
            "pause:transaction_decisions.before_publish",
            &marker,
            &release,
        );
        let append = |count: usize| {
            let writer = Arc::clone(&writer);
            move || {
                let context = AuditContext::embedded();
                for _ in 0..count {
                    writer.record(grouped_read(&context)).unwrap();
                }
            }
        };
        let snapshot = |writer: &AuditWriter| {
            let state = writer.state.lock().unwrap();
            (
                state.registry.flush_running(),
                state.registry.flushing.len(),
                state.registry.delta.len(),
                state.sequence,
            )
        };
        let flusher = std::thread::spawn(append(DELTA));
        let paused = wait_for(&marker);
        // Grouped reads may still wait for group fsyncs at the backlog cap;
        // those are not paused, so completion here proves no flush wait.
        let limit = LIVENESS;
        // PENDING - 1 more deltas are accepted while the first is flushed:
        // all but the last queue, and the last is the full active delta.
        let queued = within(limit, append((PENDING - 1) * DELTA));
        let observed = {
            let writer = Arc::clone(&writer);
            within(limit, move || snapshot(&writer))
        };
        // One more delta reaches the bound; the record after it waits and
        // has not taken a chain position while the flush is held.
        let (blocked_early, blocked_late, blocked) = within(HELD, append(DELTA + 1));
        let held = (snapshot(&writer), release.exists());
        std::fs::write(&release, b"continue").unwrap();
        flusher.join().unwrap();
        queued.2.join().unwrap();
        observed.2.join().unwrap();
        blocked.join().unwrap();
        assert!(paused, "registry flush did not reach its storage boundary");
        queued.0.expect("queued deltas must not wait for the flush");
        assert_eq!(
            observed
                .0
                .expect("state lock must be free during the flush"),
            (true, PENDING - 1, DELTA, (PENDING * DELTA) as u64)
        );
        assert!(blocked_early.is_none(), "the queue grew past its bound");
        assert_eq!(
            held,
            (
                (true, PENDING, DELTA, ((PENDING + 1) * DELTA) as u64),
                false
            )
        );
        blocked_late.recv().unwrap();
        // The flushing thread wrote every queued batch as well.
        assert_eq!(
            snapshot(&writer),
            (false, 0, 1, ((PENDING + 1) * DELTA + 1) as u64)
        );
        drop(env);
        writer.flush_and_shutdown().unwrap();
        drop(writer);
        verify_hash_chain(root.path()).unwrap();
        let writer = AuditWriter::open(root.path()).unwrap();
        assert_eq!(
            writer.state.lock().unwrap().sequence,
            ((PENDING + 1) * DELTA + 1) as u64
        );
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn failed_out_of_lock_flush_stays_visible_and_fails_closed_until_retried() {
        let root = tempfile::tempdir().unwrap();
        let writer = AuditWriter::open(root.path()).unwrap();
        let ids: Vec<_> = (0..=DELTA)
            .map(|_| crate::transaction_journal::TransactionId::new())
            .collect();
        let marker = root.path().join("marker");
        let release = root.path().join("release");
        let env = crate::failpoint::test_env(
            "error:transaction_decisions.before_publish",
            &marker,
            &release,
        );
        // The filling projection is durable and acknowledged; only the
        // registry cache write behind it fails.
        fill_with_projections(&writer, &ids[..DELTA]);
        assert!(
            !writer.is_available(),
            "readiness hid a failed registry flush"
        );
        {
            let state = writer.state.lock().unwrap();
            assert!(state.writer_error.is_none());
            assert!(state.preappend_unavailable);
            assert!(!state.registry.flush_running());
            assert_eq!(
                state
                    .registry
                    .flushing
                    .iter()
                    .map(|b| b.len())
                    .collect::<Vec<_>>(),
                [DELTA]
            );
            assert_eq!(state.durable_sequence, DELTA as u64);
        }
        // Failed entries remain visible: dedupe and lookup still see them.
        assert!(writer.has_durable_transaction_projection(ids[0]).unwrap());
        writer
            .project_committed_transaction(ids[0], &mutation_audit())
            .unwrap();
        // Every new append retries the flush first and is refused with no
        // audit bytes while the registry cannot be written, as before.
        let before = fs::read(audit_log_path(root.path())).unwrap();
        assert!(
            writer
                .project_committed_transaction(ids[DELTA], &mutation_audit())
                .is_err()
        );
        let context = AuditContext::embedded();
        assert!(writer.record(grouped_read(&context)).is_err());
        assert_eq!(fs::read(audit_log_path(root.path())).unwrap(), before);
        assert_eq!(writer.state.lock().unwrap().sequence, DELTA as u64);
        assert!(!writer.is_available());
        // Crash now: the durable log alone recovers every acknowledged entry.
        let image = crash_image(root.path());
        drop(env);
        {
            verify_hash_chain(image.path()).unwrap();
            let recovered = AuditWriter::open(image.path()).unwrap();
            assert_eq!(recovered.state.lock().unwrap().sequence, DELTA as u64);
            for id in &ids[..DELTA] {
                assert!(recovered.has_durable_transaction_projection(*id).unwrap());
            }
        }
        // Once storage recovers, the next append writes the pending batch,
        // succeeds and clears readiness.
        writer
            .project_committed_transaction(ids[DELTA], &mutation_audit())
            .unwrap();
        assert!(writer.is_available());
        {
            let state = writer.state.lock().unwrap();
            assert!(state.registry.flushing.is_empty());
            assert_eq!(state.registry.delta.len(), 1);
            assert_eq!(state.sequence, DELTA as u64 + 1);
        }
        for id in &ids {
            assert!(writer.has_durable_transaction_projection(*id).unwrap());
        }
        writer.flush_and_shutdown().unwrap();
        drop(writer);
        verify_hash_chain(root.path()).unwrap();
        let writer = AuditWriter::open(root.path()).unwrap();
        for id in &ids {
            assert!(writer.has_durable_transaction_projection(*id).unwrap());
        }
    }

    #[test]
    fn denied_or_cancelled_registry_does_not_append_or_leak() {
        let root = tempfile::tempdir().unwrap();
        crate::relational::wal_decode::with_test_storage_pool(1, |used| {
            assert!(AuditWriter::open(root.path()).is_err());
            assert!(!audit_log_path(root.path()).exists());
            assert_eq!(used(), 0);
        });
        crate::relational::wal_decode::with_test_storage_pool(2 * 1024 * 1024, |used| {
            let flag = Arc::new(AtomicBool::new(true));
            assert!(
                crate::relational::with_sql_cancellation(flag, || AuditWriter::open(root.path()))
                    .is_err()
            );
            assert!(!audit_log_path(root.path()).exists());
            assert_eq!(used(), 0);
        });
    }

    /// Every `.rseg` file below the registry's scratch directories.
    #[cfg(feature = "fault-injection")]
    fn scratch_files(audit: &Path) -> Vec<PathBuf> {
        fn walk(path: &Path, out: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), out);
                } else {
                    out.push(entry.path());
                }
            }
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(audit).unwrap() {
            let entry = entry.unwrap();
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".chiron-decisions-")
            {
                walk(&entry.path(), &mut out);
            }
        }
        out
    }

    /// Registry runs and merges are rebuildable scratch: writing several
    /// deltas issues no file or directory fsync for them. The audit log
    /// itself keeps its group commit (not an atomic write, so not counted).
    #[cfg(feature = "fault-injection")]
    #[test]
    fn registry_scratch_runs_and_merges_issue_no_durability_syncs() {
        let root = tempfile::tempdir().unwrap();
        let audit = audit_log_path(root.path()).parent().unwrap().to_path_buf();
        let writer = AuditWriter::open(root.path()).unwrap();
        writer.set_relaxed(true);
        writer.set_read_ack(ReadAck::Grouped);
        keep_access_entries(&writer);
        let recording = crate::fs_util::sync_log::record_under(root.path());
        let context = AuditContext::embedded();
        // Four full deltas: four sort runs and three level merges.
        for _ in 0..4 * DELTA + 1 {
            writer.record(grouped_read(&context)).unwrap();
        }
        writer.flush_and_shutdown().unwrap();
        let synced = recording.synced();
        let files = scratch_files(&audit);
        assert!(
            files.iter().any(|path| path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|name| name.to_string_lossy().starts_with("merge-"))),
            "no registry merge was written: {files:?}"
        );
        let scratch: Vec<_> = synced
            .iter()
            .filter(|path| path.to_string_lossy().contains(".chiron-decisions-"))
            .collect();
        assert_eq!(
            scratch.len(),
            0,
            "registry scratch durability syncs: {scratch:?}"
        );
        assert_eq!(writer.state.lock().unwrap().sequence, 4 * DELTA as u64 + 1);
        drop(writer);
        verify_hash_chain(root.path()).unwrap();
    }

    #[cfg(feature = "fault-injection")]
    fn open_journal(root: &Path) -> Arc<crate::transaction_journal::TransactionJournal> {
        let marker = root.join(crate::transaction_journal::TRANSACTION_FORMAT_MARKER);
        if !marker.exists() {
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(&marker, format!("CHIRONTXN2\n{}\n", uuid::Uuid::new_v4())).unwrap();
            File::open(&marker).unwrap().sync_all().unwrap();
            sync_directory(marker.parent().unwrap()).unwrap();
        }
        crate::transaction_journal::TransactionJournal::open(root).unwrap()
    }

    #[cfg(feature = "fault-injection")]
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                copy_tree(&entry.path(), &to.join(entry.file_name()));
            } else if kind.is_file() {
                fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
            }
        }
    }

    /// Registry scratch is never fsynced, so recovery must not depend on it.
    /// A recovery checkpoint fsyncs every run it publishes itself, and a
    /// crash in the middle of a scratch flush (its unsynced files torn) still
    /// recovers exactly the acknowledged audit log: with the journal the
    /// leftover directory is removed, without it the leftover is ignored.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn torn_unsynced_registry_scratch_cannot_change_recovery() {
        let root = tempfile::tempdir().unwrap();
        let journal = open_journal(root.path());
        let writer = AuditWriter::open_with_journal(root.path(), Arc::clone(&journal)).unwrap();
        let ids: Vec<_> = (0..3 * DELTA)
            .map(|_| crate::transaction_journal::TransactionId::new())
            .collect();
        fill_with_projections(&writer, &ids[..DELTA]);
        fill_with_projections(&writer, &ids[DELTA..2 * DELTA]);
        // Publication links the unsynced scratch runs into a generation and
        // must fsync each of them and the generation before CURRENT.
        let recording = crate::fs_util::sync_log::record_under(root.path());
        writer.checkpoint_recovery().unwrap();
        let synced = recording.synced();
        drop(recording);
        let checkpoints = root.path().join("audit/.chiron-decision-checkpoint");
        let generation = fs::read_dir(&checkpoints)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("generation-")
            })
            .unwrap();
        let runs: Vec<_> = fs::read_dir(&generation)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(!runs.is_empty());
        for run in runs.iter().chain([&generation, &checkpoints]) {
            assert!(synced.contains(run), "{} was not synced", run.display());
        }

        // Crash while the third delta's scratch flush is in flight.
        let marker = root.path().join("marker");
        let release = root.path().join("release");
        let env = crate::failpoint::test_env(
            "pause:transaction_decisions.before_publish",
            &marker,
            &release,
        );
        let filler = {
            let (writer, ids) = (Arc::clone(&writer), ids[2 * DELTA..].to_vec());
            std::thread::spawn(move || fill_with_projections(&writer, &ids))
        };
        let paused = wait_for(&marker);
        let images = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        for image in &images {
            copy_tree(root.path(), image.path());
            for name in ["marker", "release"] {
                let _ = fs::remove_file(image.path().join(name));
            }
            // Model lost unsynced writes: tear every scratch file.
            let torn = scratch_files(&image.path().join("audit"));
            assert!(!torn.is_empty());
            for path in torn {
                let length = fs::metadata(&path).unwrap().len();
                fs::write(&path, vec![0xA5; (length / 2) as usize]).unwrap();
            }
        }
        std::fs::write(&release, b"continue").unwrap();
        filler.join().unwrap();
        drop(env);
        assert!(paused, "registry flush did not reach its storage boundary");
        writer.flush_and_shutdown().unwrap();
        drop(writer);
        drop(journal);

        let leftovers = |image: &Path| -> Vec<std::ffi::OsString> {
            fs::read_dir(image.join("audit"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .filter(|name| name.to_string_lossy().starts_with(".chiron-decisions-"))
                .collect()
        };
        // Journal installation: checkpoint prefix plus the verified suffix.
        let image = images[0].path();
        let copied = leftovers(image);
        let recovered = AuditWriter::open_with_journal(image, open_journal(image)).unwrap();
        assert_eq!(recovered.state.lock().unwrap().sequence, 3 * DELTA as u64);
        assert_eq!(
            recovered
                .state
                .lock()
                .unwrap()
                .registry
                .recovery_decoded_records,
            DELTA as u64,
            "recovery must resume from the published checkpoint"
        );
        for id in &ids {
            assert!(recovered.has_durable_transaction_projection(*id).unwrap());
        }
        let after = leftovers(image);
        assert_eq!(after.len(), 1);
        assert!(copied.iter().all(|name| !after.contains(name)));
        drop(recovered);
        verify_hash_chain(image).unwrap();

        // Standalone writer: the full log is rebuilt; the torn leftover is
        // never opened.
        let image = images[1].path();
        let copied = leftovers(image);
        let recovered = AuditWriter::open(image).unwrap();
        assert_eq!(recovered.state.lock().unwrap().sequence, 3 * DELTA as u64);
        assert_eq!(
            recovered
                .state
                .lock()
                .unwrap()
                .registry
                .recovery_decoded_records,
            3 * DELTA as u64
        );
        for id in &ids {
            assert!(recovered.has_durable_transaction_projection(*id).unwrap());
        }
        assert!(copied.iter().all(|name| leftovers(image).contains(name)));
        drop(recovered);
        verify_hash_chain(image).unwrap();
    }
}
