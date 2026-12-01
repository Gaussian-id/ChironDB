//! Append-only lookup over the engine's accounted encrypted runs.
//! Each key is inserted once. Failed merges leave all installed runs intact.
//! The owner validates versioned metadata before using a published generation.

use super::{checkpoint::sort, segment, *};
use serde::de::DeserializeOwned;
const SCRATCH_PREFIX: &str = ".chiron-decisions-";
/// Runs are merged only while the result stays within this many records. A
/// segment's JSON metadata (Bloom filter and sparse directory) is capped at
/// 16 MiB, which a run of about four million records no longer fits; an
/// unbounded merge made the map refuse every insert from 2^22 entries on.
const MAX_RUN_RECORDS: u64 = 1 << 20;
mod checkpoint;
mod cursor;
pub(crate) use cursor::Cursor;

#[derive(Debug)]
pub(crate) struct DiskMap {
    // Runs drop before the parent directory. Each reader owns its child run.
    levels: [Option<Arc<segment::SegmentReader>>; 64],
    directory: Arc<tempfile::TempDir>,
    /// Fixed by the owner at creation: whether runs and merges are fsynced.
    /// A published checkpoint fsyncs every run it links either way.
    durability: crate::fs_util::Durability,
    checkpoint_generation: Option<Arc<segment::Generation>>,
    generation_pins: Vec<std::sync::Weak<segment::Generation>>,
    _pins_memory: wal_decode::MetadataCharge,
    // Last: directory/generation paths and their owners drop before admission.
    _memory: wal_decode::MetadataCharge,
}

pub(crate) struct Batch {
    sorter: sort::Sorter,
    count: usize,
}

impl Batch {
    pub(crate) fn insert(&mut self, key: &[u8], value: &impl Serialize) -> Result<()> {
        self.sorter.push(segment::SegmentRecord::json_admitted(
            segment::RecordBytes::copy(key)?,
            value,
        )?)?;
        self.count += 1;
        Ok(())
    }
}

impl DiskMap {
    pub(crate) fn new(parent: &Path) -> Result<Self> {
        Self::create(parent, crate::fs_util::Durability::Durable)
    }

    /// A map whose runs and merges skip file and directory fsync. Only for an
    /// owner that rebuilds the map from its own durable source on every start
    /// and never reopens the directory (see `audit::registry`).
    pub(crate) fn scratch(parent: &Path) -> Result<Self> {
        Self::create(parent, crate::fs_util::Durability::Scratch)
    }

    fn create(parent: &Path, durability: crate::fs_util::Durability) -> Result<Self> {
        let mut memory = wal_decode::MetadataCharge::default();
        memory.prepare(
            (parent.as_os_str().len() as u64)
                .checked_mul(8)
                .and_then(|n| n.checked_add(4096))
                .ok_or_else(sql_overloaded)?,
        )?;
        fs::create_dir_all(parent)?;
        Ok(Self {
            levels: std::array::from_fn(|_| None),
            directory: Arc::new(
                tempfile::Builder::new()
                    .prefix(SCRATCH_PREFIX)
                    .tempdir_in(parent)?,
            ),
            durability,
            checkpoint_generation: None,
            generation_pins: Vec::new(),
            _pins_memory: wal_decode::MetadataCharge::default(),
            _memory: memory,
        })
    }

    #[cfg(test)]
    pub(crate) fn get<V: DeserializeOwned>(&self, key: &[u8]) -> Result<Option<V>> {
        self.get_owned::<V>(key)?
            .map(|value| value.consume(Ok))
            .transpose()
    }

    pub(crate) fn get_owned<V: DeserializeOwned>(
        &self,
        key: &[u8],
    ) -> Result<Option<wal_decode::Owned<V>>> {
        for reader in self.levels.iter().flatten() {
            let metadata = reader.metadata();
            if metadata.min_key.as_deref().is_none_or(|min| key < min)
                || metadata.max_key.as_deref().is_none_or(|max| key > max)
                || !metadata.may_contain(key)
            {
                continue;
            }
            let mut cursor = reader.prefix_cursor(key)?;
            if let Some(record) = cursor.next().transpose()?
                && record.key.as_slice() == key
            {
                return Ok(Some(wal_decode::decode(&record.value)?));
            }
        }
        Ok(None)
    }

    pub(crate) fn insert_batch(
        &mut self,
        fill: impl FnOnce(&mut Batch) -> Result<()>,
    ) -> Result<()> {
        self.insert_batch_capped(MAX_RUN_RECORDS, fill)
    }

    fn insert_batch_capped(
        &mut self,
        max_run_records: u64,
        fill: impl FnOnce(&mut Batch) -> Result<()>,
    ) -> Result<()> {
        let mut batch = Batch {
            sorter: sort::Sorter::with_durability(
                self.directory.path(),
                segment::SegmentKind::Index,
                1,
                self.durability,
            )?,
            count: 0,
        };
        fill(&mut batch)?;
        if batch.count == 0 {
            return Ok(());
        }
        let mut reader = Arc::new(
            batch
                .sorter
                .finish()?
                .into_reader()?
                .with_scratch_parent(Arc::clone(&self.directory)),
        );
        // Bit `slot` is set once that run has been merged into `reader`.
        let mut merged = 0_u64;
        let mut free = None;
        for (slot, previous) in self.levels.iter().enumerate() {
            let Some(previous) = previous else {
                free = Some(slot);
                break;
            };
            if previous
                .metadata()
                .record_count
                .saturating_add(reader.metadata().record_count)
                > max_run_records
            {
                // A full run is left as it is; the batch carries on upwards.
                continue;
            }
            let directory = tempfile::Builder::new()
                .prefix("merge-")
                .tempdir_in(self.directory.path())?;
            let path = directory.path().join("index.rseg");
            segment::write_segment_stream_as(
                &path,
                segment::SegmentKind::Index,
                1,
                self.durability,
                || sort::Merge::readers(previous, &reader),
            )?;
            reader = Arc::new(
                segment::SegmentReader::open_scratch(&path, directory)?
                    .with_scratch_parent(Arc::clone(&self.directory)),
            );
            merged |= 1 << slot;
        }
        // No empty slot above: reuse the lowest one this batch absorbed.
        let Some(target) = free.or_else(|| (merged != 0).then(|| merged.trailing_zeros() as usize))
        else {
            return Err(sql_overloaded());
        };
        crate::failpoint::check("transaction_decisions.before_publish")?;
        // Publish only after every replacement file is written and authenticated.
        for slot in 0..self.levels.len() {
            if merged & (1 << slot) != 0 {
                self.levels[slot] = None;
            }
        }
        self.levels[target] = Some(reader);
        Ok(())
    }

    pub(crate) fn cleanup_interrupted(parent: &Path) -> Result<()> {
        if !parent.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(SCRATCH_PREFIX)
            {
                // remove_dir_all does not follow a directory symlink.
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(())
    }

    pub(crate) fn is_journal_scratch(path: &Path) -> bool {
        path.parent().is_some_and(|parent| {
            parent.ends_with(crate::transaction_journal::TRANSACTION_JOURNAL_DIR)
        }) && path.file_name().is_some_and(|name| {
            name.to_string_lossy().starts_with(SCRATCH_PREFIX) || name == checkpoint::DIRECTORY
        }) || path.parent().is_some_and(|parent| {
            parent.ends_with(crate::transaction_journal::TRANSACTION_AUTHORITY_DIR)
        }) && path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(SCRATCH_PREFIX))
            || path
                .parent()
                .is_some_and(|parent| parent.ends_with("audit"))
                && path.file_name().is_some_and(|name| {
                    name.to_string_lossy().starts_with(SCRATCH_PREFIX)
                        || name == checkpoint::DIRECTORY
                })
    }

    /// Replace the live runs only after a bounded ordered rewrite succeeds.
    /// The caller publishes metadata afterwards; CURRENT and pinned generations
    /// remain intact on a failed rewrite. Existing cursors own their old runs.
    pub(crate) fn retain(
        &mut self,
        mut keep: impl FnMut(&cursor::Record) -> Result<bool>,
    ) -> Result<()> {
        let mut input = self.cursor()?;
        let mut replacement = Self::create(
            self.directory.path().parent().expect("map parent"),
            self.durability,
        )?;
        loop {
            let mut visited = 0;
            replacement.insert_batch(|batch| {
                for record in input.by_ref().take(512) {
                    let record = record?;
                    visited += 1;
                    if keep(&record)? {
                        batch.sorter.push(record.into_inner())?;
                        batch.count += 1;
                    }
                }
                Ok(())
            })?;
            if visited == 0 {
                break;
            }
        }
        self.levels = std::mem::replace(&mut replacement.levels, std::array::from_fn(|_| None));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_metadata_refuses_without_activation_and_survives_map_drop() {
        memory::with_storage_pool(4 * 1024 * 1024, |pool| {
            let parent = tempfile::tempdir().unwrap();
            let mut map = DiskMap::new(parent.path()).unwrap();
            map.insert_batch(|batch| batch.insert(b"one", &1)).unwrap();
            let metadata = serde_json::json!({"note":"x".repeat(20_000)});
            map.publish_checkpoint(&metadata).unwrap();
            let current = parent.path().join(checkpoint::DIRECTORY).join("CURRENT");
            let before = fs::read(&current).unwrap();
            let used = pool.used();
            let mut pressure = memory::Charge::storage();
            pressure
                .prepare(4 * 1024 * 1024 - used - memory::LEASE_ROOT_BYTES)
                .unwrap();
            assert!(matches!(
                map.load_checkpoint::<serde_json::Value>(),
                Err(GaussError::ResourceExhausted(_))
            ));
            assert_eq!(fs::read(&current).unwrap(), before);
            drop(pressure);
            assert_eq!(pool.used(), used);
            let recovered = map.load_checkpoint::<serde_json::Value>().unwrap().unwrap();
            drop(map);
            assert!(pool.used() >= 20_000);
            assert_eq!(*recovered, metadata);
            drop(recovered);
            assert_eq!(pool.used(), 0);
        });
    }

    #[test]
    fn merge_failure_retains_every_installed_run_and_releases_scratch() {
        memory::with_storage_pool(1024 * 1024, |pool| {
            let parent = tempfile::tempdir().unwrap();
            let mut map = DiskMap::new(parent.path()).unwrap();
            map.insert_batch(|batch| batch.insert(b"one", &1)).unwrap();
            // Duplicate keys are rejected by the immutable merge. Its inputs
            // remain queryable and the failed replacement directory is dropped.
            assert!(map.insert_batch(|batch| batch.insert(b"one", &2)).is_err());
            assert_eq!(map.get::<u64>(b"one").unwrap(), Some(1));
            assert_eq!(fs::read_dir(map.directory.path()).unwrap().count(), 1);
            map.insert_batch(|batch| batch.insert(b"two", &2)).unwrap();
            assert_eq!(map.get::<u64>(b"one").unwrap(), Some(1));
            assert_eq!(map.get::<u64>(b"two").unwrap(), Some(2));
            assert_eq!(map.get::<u64>(b"missing").unwrap(), None);
            drop(map);
            assert_eq!(pool.used(), 0);
            assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
        });
    }

    #[test]
    fn full_runs_are_not_merged_again_and_every_key_stays_readable() {
        memory::with_storage_pool(8 * 1024 * 1024, |pool| {
            let parent = tempfile::tempdir().unwrap();
            let mut map = DiskMap::new(parent.path()).unwrap();
            for i in 0_u32..100 {
                map.insert_batch_capped(4, |batch| batch.insert(&i.to_be_bytes(), &i))
                    .unwrap();
                let counts = map
                    .levels
                    .iter()
                    .flatten()
                    .map(|run| run.metadata().record_count);
                assert!(counts.clone().all(|count| count <= 4));
                assert_eq!(counts.sum::<u64>(), u64::from(i) + 1);
            }
            // 25 full runs: an unbounded merge would have left three.
            assert_eq!(map.levels.iter().flatten().count(), 25);
            for i in 0_u32..100 {
                assert_eq!(map.get::<u32>(&i.to_be_bytes()).unwrap(), Some(i));
            }
            let keys: Vec<Vec<u8>> = map
                .cursor()
                .unwrap()
                .map(|record| record.unwrap().key().to_vec())
                .collect();
            assert_eq!(
                keys,
                (0_u32..100)
                    .map(|i| i.to_be_bytes().to_vec())
                    .collect::<Vec<_>>()
            );
            // A duplicate that no merge sees is still caught by the ordered read.
            map.insert_batch_capped(4, |batch| batch.insert(&0_u32.to_be_bytes(), &0_u32))
                .unwrap();
            assert!(map.cursor().unwrap().any(|record| record.is_err()));
            drop(map);
            assert_eq!(pool.used(), 0);
        });
    }

    #[test]
    fn every_slot_full_refuses_the_batch_and_keeps_installed_runs() {
        memory::with_storage_pool(8 * 1024 * 1024, |_pool| {
            let parent = tempfile::tempdir().unwrap();
            let mut map = DiskMap::new(parent.path()).unwrap();
            for i in 0_u32..64 {
                map.insert_batch_capped(1, |batch| batch.insert(&i.to_be_bytes(), &i))
                    .unwrap();
            }
            assert!(
                map.insert_batch_capped(1, |batch| batch.insert(&64_u32.to_be_bytes(), &64_u32))
                    .is_err()
            );
            for i in 0_u32..64 {
                assert_eq!(map.get::<u32>(&i.to_be_bytes()).unwrap(), Some(i));
            }
        });
    }

    /// The audit registry inserts 512-entry batches of 41-byte keys. Before
    /// the run cap, batch 8,192 (2^22 entries) and every later one failed.
    #[test]
    #[ignore = "five million inserts: about a minute in release"]
    fn registry_shaped_map_grows_past_four_million_entries() {
        memory::with_storage_pool(256 * 1024 * 1024, |_pool| {
            let parent = tempfile::tempdir().unwrap();
            let mut map = DiskMap::new(parent.path()).unwrap();
            let value = "v".repeat(120);
            let key = |i: u64| {
                let mut key = [0_u8; 41];
                key[1..9].copy_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
                key[33..].copy_from_slice(&(!i).to_be_bytes());
                key
            };
            let total = 5_000_192_u64;
            for first in (0..total).step_by(512) {
                map.insert_batch(|batch| {
                    for i in first..first + 512 {
                        batch.insert(&key(i), &value)?;
                    }
                    Ok(())
                })
                .unwrap_or_else(|error| panic!("batch at entry {first}: {error}"));
            }
            for i in [0, 1, 4_194_303, 4_194_304, total - 1] {
                assert_eq!(
                    map.get::<String>(&key(i)).unwrap().as_deref(),
                    Some(&*value)
                );
            }
            assert_eq!(map.get::<String>(&key(total)).unwrap(), None);
            let runs = map.levels.iter().flatten();
            assert!(
                runs.clone()
                    .all(|run| run.metadata().record_count <= MAX_RUN_RECORDS)
            );
            assert_eq!(
                runs.map(|run| run.metadata().record_count).sum::<u64>(),
                total
            );
        });
    }

    #[test]
    fn admission_failure_keeps_old_keys_and_releases_all_reservations() {
        memory::with_storage_pool(128 * 1024, |pool| {
            let parent = tempfile::tempdir().unwrap();
            let mut map = DiskMap::new(parent.path()).unwrap();
            map.insert_batch(|batch| batch.insert(b"one", &1)).unwrap();
            let before = pool.used();
            let large = "x".repeat(256 * 1024);
            assert!(
                map.insert_batch(|batch| batch.insert(b"two", &large))
                    .is_err()
            );
            assert_eq!(pool.used(), before);
            assert_eq!(map.get::<u64>(b"one").unwrap(), Some(1));
            assert!(map.get::<String>(b"two").unwrap().is_none());
            drop(map);
            assert_eq!(pool.used(), 0);
        });
    }

    #[test]
    fn encrypted_batches_and_merges_never_stage_plaintext_decisions() {
        const CHILD: &str = "CHIRONDB_DECISION_MAP_ENCRYPTED_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "relational::disk_map::tests::encrypted_batches_and_merges_never_stage_plaintext_decisions", "--nocapture"])
                .env(CHILD, "1").output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use base64::Engine as _;
        let mut key = tempfile::NamedTempFile::new().unwrap();
        serde_json::to_writer(&mut key, &serde_json::json!({"version":1,"active_key_id":"test","keys":[{"id":"test","key_base64":base64::engine::general_purpose::STANDARD.encode([29u8;32])}]})).unwrap();
        crate::encryption::install_process_keyring(
            crate::encryption::Keyring::load(key.path()).unwrap(),
            true,
        )
        .unwrap();
        let parent = tempfile::tempdir().unwrap();
        let mut map = DiskMap::new(parent.path()).unwrap();
        let sensitive_value = "protected-principal-and-consumed-idempotency-key".repeat(16);
        fn verify(path: &Path, plaintext: &[u8]) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    verify(&entry.path(), plaintext)
                } else {
                    let bytes = fs::read(entry.path()).unwrap();
                    assert!(bytes.starts_with(b"CHIRENC1"));
                    assert!(!bytes.windows(plaintext.len()).any(|part| part == plaintext));
                }
            }
        }
        for batch_id in 0..5 {
            map.insert_batch(|batch| {
                for index in 0..128 {
                    batch.insert(
                        format!("key-{batch_id}-{index:03}").as_bytes(),
                        &sensitive_value,
                    )?;
                }
                Ok(())
            })
            .unwrap();
            verify(map.directory.path(), sensitive_value.as_bytes());
        }
        for batch_id in 0..5 {
            assert_eq!(
                map.get::<String>(format!("key-{batch_id}-127").as_bytes())
                    .unwrap(),
                Some(sensitive_value.clone())
            );
        }
        map.publish_checkpoint(&512_u64).unwrap();
        verify(
            &parent.path().join(checkpoint::DIRECTORY),
            sensitive_value.as_bytes(),
        );
        drop(map);
        let mut map = DiskMap::new(parent.path()).unwrap();
        assert_eq!(
            map.load_checkpoint::<u64>().unwrap().map(|value| *value),
            Some(512)
        );
        assert_eq!(
            map.get::<String>(b"key-4-127").unwrap(),
            Some(sensitive_value)
        );
        drop(map);
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 1);
        // Legacy whole-encrypted WAL files retain plaintext logical LSNs.
        // Verify the checkpoint's range reader authenticates and decodes the suffix.
        let legacy = tempfile::tempdir().unwrap();
        let mut wal = crate::wal::Wal::open_control_journal(legacy.path()).unwrap();
        let entry = crate::wal::WalEntry::DeleteBatch {
            ids: vec!["protected-legacy".into()],
        };
        wal.append(&entry).unwrap();
        let prefix = crate::wal::Wal::checkpoint_prefix(legacy.path(), wal.len().unwrap()).unwrap();
        wal.append(&entry).unwrap();
        drop(wal);
        let path = fs::read_dir(legacy.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|name| name == "gdwal"))
            .unwrap();
        crate::encryption::atomic_write_persistent(
            &path,
            crate::encryption::FileType::Wal,
            &fs::read(&path).unwrap(),
        )
        .unwrap();
        let stats = crate::wal::Wal::recover_checkpoint_suffix(legacy.path(), &prefix, |record| {
            assert!(matches!(
                record.entry,
                crate::wal::WalEntry::DeleteBatch { .. }
            ));
            Ok(())
        })
        .unwrap();
        assert_eq!(stats.records, 1);
    }
}

#[cfg(test)]
mod backing_tests {
    use super::*;
    use serde::ser::SerializeSeq;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Durable owners keep today's atomic-write syncs for every sort run,
    /// merge output and their directories.
    #[test]
    fn durable_map_runs_and_merges_keep_file_and_directory_syncs() {
        let parent = tempfile::tempdir().unwrap();
        let recording = crate::fs_util::sync_log::record_under(parent.path());
        let mut map = DiskMap::new(parent.path()).unwrap();
        map.insert_batch(|batch| batch.insert(b"one", &1)).unwrap();
        map.insert_batch(|batch| batch.insert(b"two", &2)).unwrap();
        let synced = recording.synced();
        let count = |directory: &str, file: bool| {
            synced
                .iter()
                .filter(|path| {
                    let (dir, is_file) = if path.to_string_lossy().ends_with(".tmp") {
                        (path.parent().unwrap(), true)
                    } else {
                        (path.as_path(), false)
                    };
                    is_file == file
                        && dir
                            .file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with(directory))
                })
                .count()
        };
        assert_eq!(
            [
                count(".chiron-relational-sort-", true),
                count(".chiron-relational-sort-", false),
                count("merge-", true),
                count("merge-", false),
            ],
            [2, 2, 1, 1],
            "{synced:?}"
        );
        assert_eq!(map.get::<u64>(b"one").unwrap(), Some(1));
    }

    #[test]
    fn map_root_refusal_precedes_directory_creation() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("missing");
        memory::with_storage_pool(1, |pool| {
            assert!(matches!(
                DiskMap::new(&missing),
                Err(GaussError::ResourceExhausted(_))
            ));
            assert!(!missing.exists());
            assert_eq!(pool.used(), 0);
        });
        memory::with_storage_pool(32 * 1024, |pool| {
            let map = DiskMap::new(&missing).unwrap();
            assert!(pool.used() >= 4096);
            drop(map);
            assert_eq!(pool.used(), 0);
            assert_eq!(fs::read_dir(&missing).unwrap().count(), 0);
        });
    }

    #[test]
    fn oversized_manifest_stops_serialization_and_preserves_previous_generation() {
        struct Many<'a> {
            visits: &'a AtomicUsize,
            chunk: &'a str,
        }
        impl Serialize for Many<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                let mut seq = serializer.serialize_seq(Some(4096))?;
                for _ in 0..4096 {
                    self.visits.fetch_add(1, Ordering::Relaxed);
                    seq.serialize_element(self.chunk)?;
                }
                seq.end()
            }
        }
        let parent = tempfile::tempdir().unwrap();
        let chunk = "x".repeat(8192);
        memory::with_storage_pool(2 * 1024 * 1024, |pool| {
            let mut map = DiskMap::new(parent.path()).unwrap();
            map.insert_batch(|batch| batch.insert(b"one", &1)).unwrap();
            map.publish_checkpoint(&17).unwrap();
            let root = parent.path().join(checkpoint::DIRECTORY);
            let current = root.join("CURRENT");
            let before = fs::read(&current).unwrap();
            let files = fs::read_dir(&root).unwrap().count();
            let used = pool.used();
            let visits = AtomicUsize::new(0);
            assert!(matches!(
                map.publish_checkpoint(&Many {
                    visits: &visits,
                    chunk: &chunk
                }),
                Err(GaussError::ResourceExhausted(_))
            ));
            assert!(visits.load(Ordering::Relaxed) < 4096);
            assert_eq!(fs::read(&current).unwrap(), before);
            assert_eq!(fs::read_dir(&root).unwrap().count(), files);
            assert_eq!(pool.used(), used);
            assert_eq!(*map.load_checkpoint::<u64>().unwrap().unwrap(), 17);
            drop(map);
            assert_eq!(pool.used(), 0);
        });
    }
}
