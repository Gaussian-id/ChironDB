use super::super::*;

fn sql(db: &Db, text: &str) -> crate::SqlExecutionResponse {
    db.execute_sql(
        serde_json::from_value(serde_json::json!({
            "statements": [{"sql": text}],
        }))
        .unwrap(),
    )
    .unwrap()
}

fn ids(db: &Db) -> Vec<i64> {
    let response = sql(db, "SELECT id FROM documents ORDER BY id");
    let crate::SqlResult::Rows { rows, .. } = &response.results[0] else {
        panic!("expected rows")
    };
    rows.iter()
        .map(|row| match row[0] {
            crate::RelationalValue::Integer(id) => id,
            _ => panic!("expected BIGINT"),
        })
        .collect()
}

fn live(root: &Path, generations: bool) -> Db {
    if generations {
        crate::storage_layout::initialize_empty(root).unwrap();
    }
    let db = Db::open(root).unwrap();
    sql(&db, "CREATE TABLE documents (id BIGINT PRIMARY KEY)");
    sql(&db, "INSERT INTO documents (id) VALUES (1)");
    db
}

#[test]
fn restore_activates_sql_snapshot_in_every_existing_db_clone() {
    for generation in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let db = live(&temp.path().join("live"), generation);
        let cloned = db.clone();
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        sql(&db, "INSERT INTO documents (id) VALUES (2)");
        db.restore(&snapshot).unwrap();
        assert_eq!(ids(&db), [1], "generation={generation}");
        assert_eq!(ids(&cloned), [1], "generation={generation}");
    }
}

#[test]
fn acknowledged_sql_after_generation_restore_survives_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("live");
    let db = live(&data, true);
    let snapshot = temp.path().join("snapshot");
    db.snapshot(&snapshot).unwrap();
    sql(&db, "INSERT INTO documents (id) VALUES (2)");
    db.restore(&snapshot).unwrap();
    let response = sql(&db, "INSERT INTO documents (id) VALUES (3)");
    assert!(response.committed);
    drop(db);
    let db = Db::open(&data).unwrap();
    assert_eq!(ids(&db), [1, 3]);
}

#[test]
fn content_restore_preserves_consumed_keys_and_invalidates_optimistic_reads() {
    for generation in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("live");
        let db = live(&data, generation);
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        let request: crate::SqlExecutionRequest = serde_json::from_value(serde_json::json!({
            "statements": [{"sql": "INSERT INTO documents (id) VALUES (2)"}],
            "idempotency_key": "after-snapshot",
        }))
        .unwrap();
        let original = db.execute_sql(request.clone()).unwrap();
        let before = db.multimodel_visibility_frontier().unwrap().unwrap();
        db.restore(&snapshot).unwrap();
        let after = db.multimodel_visibility_frontier().unwrap().unwrap();
        assert_ne!(before, after, "generation={generation}");
        assert_eq!(ids(&db), [1]);
        let replay = db.execute_sql(request.clone()).unwrap();
        assert_eq!(original.transaction_id, replay.transaction_id);
        assert_eq!(
            ids(&db),
            [1],
            "a content rollback never permits a second commit"
        );
        drop(db);
        let db = Db::open(&data).unwrap();
        assert_eq!(
            db.execute_sql(request).unwrap().transaction_id,
            original.transaction_id
        );
        assert_eq!(ids(&db), [1]);
    }
}

#[test]
fn restore_refuses_active_interactive_transactions_without_changing_sql_root() {
    for generation in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let db = live(&temp.path().join("live"), generation);
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        let audit = audit::AuditContext::embedded();
        let handle = db.begin_sql_transaction(&audit).unwrap();
        assert!(
            matches!(db.restore(&snapshot), Err(GaussError::InvalidRequest(message)) if message.contains("SQL transactions"))
        );
        assert_eq!(ids(&db), [1]);
        db.rollback_sql_transaction(&handle.handle, &audit).unwrap();
        db.restore(&snapshot).unwrap();
        assert_eq!(ids(&db), [1]);
    }
}

/// The next start installs a restore that failed after its copy was published,
/// so a write in between must be refused, not acknowledged and then dropped.
#[cfg(feature = "fault-injection")]
#[test]
fn failed_restore_that_startup_will_finish_refuses_later_writes() {
    for boundary in [
        "restore.after_generation_sync",
        "restore.after_current_switch",
        "restore.before_journal_remove",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("live");
        let db = live(&data, true);
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        {
            let _env = crate::failpoint::test_env(
                &format!("error:{boundary}"),
                &temp.path().join("marker"),
                &temp.path().join("release"),
            );
            assert!(db.restore(&snapshot).is_err(), "{boundary}");
        }
        let insert = || {
            db.execute_sql(
                serde_json::from_value(serde_json::json!({
                    "statements": [{"sql": "INSERT INTO documents (id) VALUES (2)"}],
                }))
                .unwrap(),
            )
        };
        assert!(insert().is_err(), "{boundary}");
        // A write that passed the maintenance check just before the failure.
        db.maintenance.store(false, Ordering::Release);
        assert!(insert().is_err(), "{boundary}: late write");
        drop(db);
        let db = Db::open(&data).unwrap();
        assert_eq!(ids(&db), [1], "{boundary}");
        sql(&db, "INSERT INTO documents (id) VALUES (3)");
    }
}

#[cfg(feature = "fault-injection")]
#[test]
fn restore_sql_refusal_and_publication_failure_keep_old_root_writable() {
    for generation in [false, true] {
        for boundary in [
            "restore.after_relational_validation",
            "restore.before_relational_publication",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let data = temp.path().join("live");
            let db = live(&data, generation);
            let snapshot = temp.path().join("snapshot");
            db.snapshot(&snapshot).unwrap();
            sql(&db, "INSERT INTO documents (id) VALUES (2)");
            let old_root = crate::storage_layout::resolve(&data).unwrap().active_root;
            {
                let _env = crate::failpoint::test_env(
                    &format!("error:{boundary}"),
                    &temp.path().join("marker"),
                    &temp.path().join("release"),
                );
                assert!(matches!(db.restore(&snapshot), Err(GaussError::Io(_))));
            }
            assert_eq!(
                crate::storage_layout::resolve(&data).unwrap().active_root,
                old_root
            );
            assert_eq!(
                ids(&db),
                [1, 2],
                "generation={generation}, boundary={boundary}"
            );
            sql(&db, "INSERT INTO documents (id) VALUES (3)");
            // A second restore must not encounter a stale control journal.
            db.restore(&snapshot).unwrap();
            assert_eq!(ids(&db), [1]);
            sql(&db, "INSERT INTO documents (id) VALUES (4)");
            drop(db);
            assert_eq!(ids(&Db::open(&data).unwrap()), [1, 4]);
        }
    }
}

#[test]
fn corrupt_sql_snapshot_is_rejected_before_content_activation() {
    for generation in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("live");
        let db = live(&data, generation);
        db.relational.read().checkpoint().unwrap();
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        sql(&db, "INSERT INTO documents (id) VALUES (2)");
        let old_root = crate::storage_layout::resolve(&data).unwrap().active_root;
        let checkpoint = snapshot.join("relational/checkpoint.gdx");
        let mut corrupt = fs::read(&checkpoint).unwrap();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&checkpoint, &corrupt).unwrap();
        let restored = db.restore(&snapshot);
        assert!(
            matches!(&restored, Err(GaussError::SegmentCorruption { .. })),
            "{restored:?}"
        );
        assert_eq!(
            fs::read(&checkpoint).unwrap(),
            corrupt,
            "restore changed its source"
        );
        assert_eq!(
            crate::storage_layout::resolve(&data).unwrap().active_root,
            old_root
        );
        assert_eq!(ids(&db), [1, 2]);
        sql(&db, "INSERT INTO documents (id) VALUES (3)");
        drop(db);
        assert_eq!(ids(&Db::open(&data).unwrap()), [1, 2, 3]);
    }
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_write_during_a_restore_does_not_hang_either_of_them() {
    use std::{sync::mpsc, thread, time::Duration};

    let changes = ["write", "replicated write", "compaction"];
    for (generation, change) in changes.iter().flat_map(|c| [(true, *c), (false, *c)]) {
        let case = format!("generation={generation}, {change}");
        let temp = tempfile::tempdir().unwrap();
        let db = live(&temp.path().join("live"), generation);
        db.create_collection(
            serde_json::from_value(serde_json::json!({
                "name": "docs", "vector_dim": 2, "metric": "l2",
            }))
            .unwrap(),
        )
        .unwrap();
        if change == "compaction" {
            let admin = crate::tenant::TenantScope::tenant("graph-admin", "acme");
            db.set_graph_lifecycle_scoped("docs", true, true, &admin)
                .unwrap();
        }
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();

        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let _env =
            crate::failpoint::test_env("pause:restore.after_snapshot_copy", &marker, &release);
        let (done, finished) = mpsc::channel();
        let restore = (db.clone(), done.clone());
        thread::spawn(move || {
            restore
                .1
                .send(("restore", restore.0.restore(&snapshot).is_ok()))
        });
        while !marker.exists() {
            assert!(finished.try_recv().is_err(), "{case}: no pause");
            thread::sleep(Duration::from_millis(10));
        }
        let point: Point = serde_json::from_value(serde_json::json!({
            "id": "late", "vector": [1.0, 0.0], "payload": {},
        }))
        .unwrap();
        // It may wait or be refused, but it has to come back.
        thread::spawn(move || {
            let ok = match change {
                "write" => db.upsert("docs", vec![point]).is_ok(),
                "replicated write" => db.upsert_replicated("docs", point).is_ok(),
                _ => db.compact_collection("docs").is_ok(),
            };
            done.send(("change", ok))
        });
        thread::sleep(Duration::from_millis(500));
        std::fs::write(&release, b"go").unwrap();
        for _ in 0..2 {
            let (name, ok) = finished
                .recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|_| panic!("{case}: they wait for each other"));
            assert!(ok || name == "change", "{case}: {name} failed");
        }
    }
}

#[test]
fn a_collection_newer_than_the_snapshot_does_not_block_the_next_start() {
    for generation in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("live");
        let db = live(&data, generation);
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        db.create_collection(
            serde_json::from_value(serde_json::json!({
                "name": "newer", "vector_dim": 2, "metric": "l2",
            }))
            .unwrap(),
        )
        .unwrap();
        let point = serde_json::from_value(serde_json::json!({
            "id": "one", "vector": [1.0, 0.0], "payload": {},
        }))
        .unwrap();
        db.upsert("newer", vec![point]).unwrap();
        db.restore(&snapshot).unwrap();
        assert!(db.get_points("newer", &["one".into()]).is_err());
        drop(db);
        let db = Db::open(&data).unwrap_or_else(|error| panic!("generation={generation}: {error}"));
        assert_eq!(ids(&db), [1], "generation={generation}");
    }
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_committed_write_to_a_restored_collection_survives_its_earlier_deletion() {
    for generation in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("live");
        let db = live(&data, generation);
        db.create_collection(
            serde_json::from_value(serde_json::json!({
                "name": "docs", "vector_dim": 2, "metric": "l2",
            }))
            .unwrap(),
        )
        .unwrap();
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        db.delete_collection("docs").unwrap();
        db.restore(&snapshot).unwrap();
        let point = serde_json::from_value(serde_json::json!({
            "id": "after", "vector": [1.0, 0.0], "payload": {},
        }))
        .unwrap();
        {
            // The commit is durable, but the process stops before it reaches
            // the files of the collection.
            let _env = crate::failpoint::test_env(
                "error:transaction.before_storage_projection",
                &temp.path().join("marker"),
                &temp.path().join("release"),
            );
            let _ = db.upsert("docs", vec![point]);
        }
        drop(db);
        let db = Db::open(&data).unwrap_or_else(|error| panic!("generation={generation}: {error}"));
        assert_eq!(
            db.get_points("docs", &["after".into()]).unwrap().len(),
            1,
            "generation={generation}"
        );
    }
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_restore_that_waited_for_another_one_leaves_the_database_usable() {
    use std::{thread, time::Duration};

    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("live");
    let db = live(&data, true);
    let snapshot = temp.path().join("snapshot");
    db.snapshot(&snapshot).unwrap();
    let marker = temp.path().join("marker");
    let release = temp.path().join("release");
    {
        let _env =
            crate::failpoint::test_env("pause:restore.before_current_switch", &marker, &release);
        let start = || {
            let (db, snapshot) = (db.clone(), snapshot.clone());
            thread::spawn(move || db.restore(&snapshot).is_ok())
        };
        let first = start();
        while !marker.exists() {
            thread::sleep(Duration::from_millis(10));
        }
        let second = start();
        thread::sleep(Duration::from_millis(500));
        std::fs::write(&release, b"go").unwrap();
        assert!(first.join().unwrap());
        second.join().unwrap();
    }
    sql(&db, "INSERT INTO documents (id) VALUES (2)");
    drop(db);
    assert_eq!(ids(&Db::open(&data).unwrap()), [1, 2]);
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_restore_does_not_bring_back_a_write_that_only_reached_the_journal() {
    use std::{thread, time::Duration};

    for generation in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("live");
        let db = live(&data, generation);
        db.create_collection(
            serde_json::from_value(serde_json::json!({
                "name": "docs", "vector_dim": 2, "metric": "l2",
            }))
            .unwrap(),
        )
        .unwrap();
        let snapshot = temp.path().join("snapshot");
        db.snapshot(&snapshot).unwrap();
        let point = serde_json::from_value(serde_json::json!({
            "id": "late", "vector": [1.0, 0.0], "payload": {},
        }))
        .unwrap();
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let paused =
            crate::failpoint::test_env("pause:restore.after_snapshot_copy", &marker, &release);
        let restore = {
            let db = db.clone();
            thread::spawn(move || db.restore(&snapshot).is_ok())
        };
        while !marker.exists() {
            thread::sleep(Duration::from_millis(10));
        }
        drop(paused);
        let restored = {
            let _env = crate::failpoint::test_env(
                "error:transaction.before_storage_projection",
                &temp.path().join("unused"),
                &temp.path().join("unused"),
            );
            let write = {
                let db = db.clone();
                thread::spawn(move || drop(db.upsert("docs", vec![point])))
            };
            thread::sleep(Duration::from_millis(500));
            std::fs::write(&release, b"go").unwrap();
            write.join().unwrap();
            restore.join().unwrap()
        };
        drop(db);
        let found = Db::open(&data)
            .unwrap()
            .get_points("docs", &["late".into()])
            .unwrap()
            .len();
        // Either the restore replaced the write, or it was refused and kept it.
        assert_eq!(found, usize::from(!restored), "generation={generation}");
    }
}
