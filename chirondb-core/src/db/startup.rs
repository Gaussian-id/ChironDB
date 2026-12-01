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
    crate::fs_util::cleanup_atomic_temps(data_dir)?;
    crate::encryption::verify_process_tree(data_dir)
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
