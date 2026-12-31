//! Non-mutating authority checks precede recovery and orphan cleanup.
use super::*;

pub(super) fn preflight(data_dir: &Path) -> Result<()> {
    crate::encryption::require_rotation_complete(data_dir)?;
    let layout = crate::storage_layout::resolve(data_dir)?;
    if layout.active_root != data_dir {
        crate::encryption::require_rotation_complete(&layout.active_root)?;
    }
    let catalog = read_catalog(&layout.active_root)?;
    for config in catalog.collections {
        validate_config(&config)?;
        let wal = collection_dir(&layout.active_root, &config.name).join("wal");
        if let Err(error) = Wal::validate_existing(&wal) {
            // DROP may have durably moved/removed the collection before its
            // catalog checkpoint. Normal journal recovery still validates and
            // applies the decision; this preflight must not resurrect its WAL.
            if collection_was_dropped(
                data_dir,
                &layout.active_root,
                catalog.wal_watermark,
                &config.name,
            )? {
                continue;
            }
            if matches!(error, GaussError::ResourceExhausted(_)) {
                return Err(error);
            }
            return Err(GaussError::WalCorruption {
                path: wal.display().to_string(),
                message: format!(
                    "collection '{}' requires its existing WAL: {error}; restore a verified backup before restarting; do not create an empty replacement",
                    config.name
                ),
            });
        }
    }
    Ok(())
}

fn collection_was_dropped(
    data_dir: &Path,
    root: &Path,
    watermark: u64,
    name: &str,
) -> Result<bool> {
    if data_dir
        .join(crate::transaction_journal::TRANSACTION_FORMAT_MARKER)
        .try_exists()?
    {
        return crate::transaction_journal::retained_collection_was_dropped(data_dir, name);
    }
    // Alpha layouts used the raw catalog WAL as their lifecycle authority.
    TransactionJournal::validate_existing_format(data_dir)?;
    let mut dropped = false;
    Wal::inspect_recovery_prefix(&root.join(CATALOG_WAL_DIR), watermark, |record| {
        match record.entry {
            WalEntry::DropCollection { name: found } if found == name => dropped = true,
            WalEntry::CreateCollection { config } if config.name == name => dropped = false,
            _ => {}
        }
        Ok(())
    })?;
    Ok(dropped)
}

pub(super) fn cleanup_and_verify(data_dir: &Path) -> Result<()> {
    crate::fs_util::cleanup_atomic_temps(data_dir, false)?;
    if crate::encryption::encryption_enforced() {
        // A killed restore or frontier install leaves an unpublished copy with
        // half-written files. A common frontier refuses restores altogether.
        if !crate::security::onboarding::has_common_frontier(data_dir)? {
            super::roll_back_unpublished_generation_restore(data_dir)?;
        }
        super::common_frontier::cleanup_staging(data_dir)?;
        let root = crate::storage_layout::resolve(data_dir)?.active_root;
        let mut collections = Vec::new();
        if collections_dir(&root).try_exists()? {
            for entry in fs::read_dir(collections_dir(&root))? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    collections.push(entry.path());
                }
            }
        }
        repair_torn_tails(data_dir, &root, &collections)?;
        for collection in &collections {
            discard_unfinished_builds(&collection.join("searchers"))?;
        }
        discard_unreadable_live_graphs(data_dir, crate::encryption::verify_process_tree)?;
    }
    crate::encryption::verify_process_tree(data_dir)
}

/// The encrypted-tree check refuses incomplete frames, so what a killed append
/// left in a live log must go before it. Recovery would cut the same bytes.
fn repair_torn_tails(data_dir: &Path, root: &Path, collections: &[PathBuf]) -> Result<()> {
    Wal::repair_torn_tail(&data_dir.join(crate::transaction_journal::TRANSACTION_JOURNAL_DIR))?;
    Wal::repair_torn_tail(&root.join(CATALOG_WAL_DIR))?;
    Wal::repair_torn_tail(&root.join("relational/wal"))?;
    for collection in collections {
        Wal::repair_torn_tail(&collection.join("wal"))?;
    }
    crate::audit::repair_active_tail(data_dir)
}

/// Index builds write plaintext and encrypt each file when it is complete, so
/// a killed build leaves plaintext. None of it is published: recovery drops
/// staging directories, and a resumed build redoes files that are missing.
fn discard_unfinished_builds(searchers: &Path) -> Result<()> {
    if !fs::symlink_metadata(searchers).is_ok_and(|metadata| metadata.is_dir()) {
        return Ok(());
    }
    for entry in fs::read_dir(searchers)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if name.starts_with(".sg-") && name.contains(".tmp-") {
            durable_remove_dir_all(&entry.path())?;
        } else if name == crate::build_progress::BUILDS_DIR {
            crate::encryption::remove_plaintext_files(&entry.path())?;
        }
    }
    Ok(())
}

/// A saved live graph is a cache: a damaged one is removed here, before an
/// encrypted-tree check would refuse the whole database because of it.
pub(crate) fn discard_unreadable_live_graphs(
    data_dir: &Path,
    verify: impl Fn(&Path) -> Result<()>,
) -> Result<()> {
    // An unfinished migration compares the old generation when it resumes.
    if crate::storage_layout::encryption_migration_pending(data_dir)? {
        return Ok(());
    }
    let mut roots = vec![data_dir.to_path_buf()];
    let generations = data_dir.join(crate::storage_layout::GENERATIONS_DIR);
    if generations.try_exists()? {
        for entry in fs::read_dir(generations)? {
            roots.push(entry?.path());
        }
    }
    for root in roots {
        let collections = collections_dir(&root);
        if !collections.try_exists()? {
            continue;
        }
        for entry in fs::read_dir(collections)? {
            let graph = entry?.path().join(crate::h2qg::saved::DIRECTORY);
            if graph.is_dir()
                && let Err(error) = verify(&graph)
            {
                tracing::warn!(%error, "a damaged saved graph was removed; its index is built again");
                durable_remove_dir_all(&graph)?;
            }
        }
    }
    Ok(())
}

/// A step of [`Db::open_with_cold_object_store_config_and_phases`], reported
/// as it starts so a server can tell "recovering" from "dead".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenPhase {
    /// Data-directory lock, format preflight and interrupted-restore recovery.
    Preflight,
    /// Transaction journal open and storage-projection recovery.
    TransactionJournal,
    /// Relational engine open and its WAL replay.
    Relational,
    /// Collection WAL and sealed-segment recovery.
    Collections,
    /// Audit log open and audit-projection recovery.
    Audit,
    /// Identity authority open and installation binding.
    Identity,
    /// Recovered mutable-index rebuild scheduling and graph backfills.
    Indexes,
}

impl OpenPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::TransactionJournal => "transaction_journal",
            Self::Relational => "relational",
            Self::Collections => "collections",
            Self::Audit => "audit",
            Self::Identity => "identity",
            Self::Indexes => "indexes",
        }
    }

    /// `pause:<name>` holds open at this phase in `fault-injection` builds.
    fn failpoint(self) -> &'static str {
        match self {
            Self::Preflight => "db_open.preflight",
            Self::TransactionJournal => "db_open.transaction_journal",
            Self::Relational => "db_open.relational",
            Self::Collections => "db_open.collections",
            Self::Audit => "db_open.audit",
            Self::Identity => "db_open.identity",
            Self::Indexes => "db_open.indexes",
        }
    }
}

/// Reports each open phase to the caller and logs the previous one's
/// duration at INFO.
pub(super) struct OpenPhases<'a> {
    report: &'a dyn Fn(OpenPhase),
    opened: Instant,
    current: Option<(OpenPhase, Instant)>,
}

impl<'a> OpenPhases<'a> {
    pub(super) fn new(report: &'a dyn Fn(OpenPhase)) -> Self {
        Self {
            report,
            opened: Instant::now(),
            current: None,
        }
    }

    pub(super) fn enter(&mut self, phase: OpenPhase) -> Result<()> {
        self.finish_current();
        (self.report)(phase);
        self.current = Some((phase, Instant::now()));
        crate::failpoint::check(phase.failpoint())
    }

    pub(super) fn finish(mut self) {
        self.finish_current();
        tracing::info!(
            duration_ms = self.opened.elapsed().as_millis() as u64,
            "database open finished"
        );
    }

    fn finish_current(&mut self) {
        if let Some((phase, started)) = self.current.take() {
            tracing::info!(
                phase = phase.as_str(),
                duration_ms = started.elapsed().as_millis() as u64,
                "database open phase finished"
            );
        }
    }
}
