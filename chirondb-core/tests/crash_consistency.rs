#![cfg(feature = "fault-injection")]

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chirondb_core::{
    CollectionConfig, Db, DistanceMetric, MultiModelTransactionRequest, Point, RelationalValue,
    SqlExecutionRequest, SqlResult, SqlStatementRequest, audit,
    encryption::{self, FileType, Keyring},
    fs_util,
    graph::{
        ConfigureEdgeTypeRequest, GraphDirection, GraphRelationScope, GraphTraverseRequest,
        RelateBatchRequest, RelateRequest, TraversalBudget,
    },
    storage_layout,
    tenant::TenantScope,
};
use serde_json::json;

const CHILD_MODE: &str = "CHIRONDB_CRASH_CHILD_MODE";

#[cfg(unix)]
#[test]
#[ignore = "release qualification: 1000 physical SIGKILL/reopen cycles per encryption mode"]
fn release_recovery_campaign_checks_acknowledged_sql_vector_and_graph() {
    const TEST: &str = "release_recovery_campaign_checks_acknowledged_sql_vector_and_graph";
    if std::env::var_os(CHILD_MODE).is_some() {
        let data = required_path("CHIRONDB_DATA_DIR");
        if std::env::var("CHIRONDB_CAMPAIGN_ENCRYPTED").unwrap() == "true" {
            encryption::install_process_keyring(
                Keyring::load(required_path("CHIRONDB_KEYRING")).unwrap(),
                true,
            )
            .unwrap();
        }
        if child_mode("campaign-init") {
            storage_layout::initialize_empty(&data).unwrap();
            let db = Db::open(&data).unwrap();
            db.create_collection(collection_config()).unwrap();
            let scope = TenantScope::tenant("restore-writer", "acme");
            db.set_graph_lifecycle_scoped("docs", true, true, &scope)
                .unwrap();
            db.configure_edge_type_scoped(
                "docs",
                ConfigureEdgeTypeRequest {
                    name: "cites".into(),
                    weight_property: None,
                },
                true,
                &scope,
            )
            .unwrap();
            restore_sql(&db, "CREATE TABLE documents (id BIGINT PRIMARY KEY)");
            restore_knowledge(&db, 1);
            let batch = db
                .relate_batch_scoped(
                    "docs",
                    campaign_edges(false),
                    true,
                    &TenantScope::tenant("restore-writer", "acme"),
                )
                .unwrap();
            assert!(batch.receipt.durable);
            fs::write(
                required_path("CHIRONDB_CAMPAIGN_ACKS"),
                serde_json::to_vec(&batch.edge_ids).unwrap(),
            )
            .unwrap();
            db.flush_wals().unwrap();
        } else {
            let db = Db::open(&data).unwrap();
            assert_restored_knowledge(&db, &[1]);
            if child_mode("campaign-work") {
                db.relate_batch_scoped(
                    "docs",
                    campaign_edges(true),
                    true,
                    &TenantScope::tenant("restore-writer", "acme"),
                )
                .unwrap();
            } else {
                let acked: Vec<chirondb_core::graph::EdgeToken> = serde_json::from_slice(
                    &fs::read(required_path("CHIRONDB_CAMPAIGN_ACKS")).unwrap(),
                )
                .unwrap();
                let replay = db
                    .relate_batch_scoped(
                        "docs",
                        campaign_edges(false),
                        true,
                        &TenantScope::tenant("restore-writer", "acme"),
                    )
                    .unwrap();
                assert!(replay.receipt.replayed);
                assert_eq!(replay.edge_ids, acked);
                let query = serde_json::from_value(json!({
                    "anchors": ["document-1"], "edge_types": ["cites"], "direction": "outgoing", "returns": "edges", "with_payload": true,
                    "budget": TraversalBudget { max_depth: 1, ..Default::default() }
                })).unwrap();
                let traversal = db
                    .traverse_query_scoped(
                        "docs",
                        query,
                        &TenantScope::tenant("restore-reader", "acme"),
                    )
                    .unwrap();
                assert!(traversal.truncation.is_none() && traversal.warnings.is_empty());
                let chirondb_core::graph::GraphTraversalRows::Edges(edges) = traversal.result
                else {
                    panic!("expected edge rows")
                };
                assert!(
                    matches!(edges.len(), 51 | 101),
                    "partial graph batch: {}",
                    edges.len()
                );
                let mut ordinals = std::collections::BTreeSet::new();
                let mut edge_ids = std::collections::HashSet::new();
                for edge in edges {
                    assert!(edge_ids.insert(edge.id.clone()));
                    assert_eq!(edge.source, "document-1");
                    assert_eq!(edge.target, "source-1");
                    assert_eq!(edge.edge_type, "cites");
                    if let Some(ordinal) = edge
                        .properties
                        .unwrap()
                        .get("campaign_ordinal")
                        .and_then(serde_json::Value::as_u64)
                    {
                        assert!(ordinals.insert(ordinal));
                        if ordinal < 50 {
                            assert_eq!(edge.id, acked[ordinal as usize]);
                        }
                    }
                }
                let expected = (0..50)
                    .chain(if ordinals.len() == 100 {
                        100..150
                    } else {
                        100..100
                    })
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(ordinals, expected);
                let points = db
                    .get_points("docs", &["document-1".into(), "source-1".into()])
                    .unwrap();
                assert!(points.iter().all(|point| point.vector == [1.0, 2.0]
                    && point.payload == json!({"source": point.id})));
                audit::verify_hash_chain(&data).unwrap();
            }
        }
        return;
    }
    let cycles = std::env::var("CHIRONDB_RECOVERY_CYCLES")
        .map(|value| value.parse::<usize>().unwrap())
        .unwrap_or(1000);
    assert!(cycles > 0);
    for encrypted in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let keyring = temp.path().join("keys.json");
        let acknowledgments = temp.path().join("acks.json");
        write_keyring(&keyring, "key-old1");
        let init = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--ignored"])
            .env(CHILD_MODE, "campaign-init")
            .env("CHIRONDB_CAMPAIGN_ENCRYPTED", encrypted.to_string())
            .env("CHIRONDB_KEYRING", &keyring)
            .env("CHIRONDB_CAMPAIGN_ACKS", &acknowledgments)
            .env("CHIRONDB_DATA_DIR", &base)
            .env_remove("CHIRONDB_FAILPOINT")
            .output()
            .unwrap();
        assert_succeeded(init);
        for cycle in 0..cycles {
            let case = tempfile::tempdir_in(temp.path()).unwrap();
            let data = case.path().join("data");
            copy_campaign_fixture(&base, &data);
            let boundary = [
                "atomic.before_temp_sync",
                "atomic.after_temp_sync",
                "transaction.after_commit",
                "graph_batch.after_prepare",
            ][cycle % 4];
            // Ignored parent must pass --ignored to each exact child too.
            let marker = case.path().join("marker");
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST, "--ignored", "--nocapture"])
                .env(CHILD_MODE, "campaign-work")
                .env("CHIRONDB_CAMPAIGN_ENCRYPTED", encrypted.to_string())
                .env("CHIRONDB_KEYRING", &keyring)
                .env("CHIRONDB_CAMPAIGN_ACKS", &acknowledgments)
                .env("CHIRONDB_DATA_DIR", &data)
                .env("CHIRONDB_FAILPOINT", format!("pause:{boundary}"))
                .env("CHIRONDB_FAILPOINT_MARKER", &marker)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = command.spawn().unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            while !marker.exists() && Instant::now() < deadline {
                if child.try_wait().unwrap().is_some() {
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "campaign child missed {boundary}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert!(marker.exists(), "campaign did not reach {boundary}");
            child.kill().unwrap();
            assert_sigkilled(child.wait_with_output().unwrap());
            let verified = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--ignored"])
                .env(CHILD_MODE, "campaign-verify")
                .env("CHIRONDB_CAMPAIGN_ENCRYPTED", encrypted.to_string())
                .env("CHIRONDB_KEYRING", &keyring)
                .env("CHIRONDB_CAMPAIGN_ACKS", &acknowledgments)
                .env("CHIRONDB_DATA_DIR", &data)
                .env_remove("CHIRONDB_FAILPOINT")
                .output()
                .unwrap();
            if !verified.status.success() {
                let retained = case.keep();
                panic!(
                    "encrypted={encrypted} cycle={} boundary={boundary} status={} retained={} stdout={} stderr={}",
                    cycle + 1,
                    verified.status,
                    retained.display(),
                    String::from_utf8_lossy(&verified.stdout),
                    String::from_utf8_lossy(&verified.stderr)
                );
            }
            if let Some(path) = std::env::var_os("CHIRONDB_CRASH_CAMPAIGN_EVIDENCE") {
                use std::io::Write;
                let mut file = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .unwrap();
                writeln!(file, "{}", json!({"encrypted": encrypted, "cycle": cycle + 1, "boundary": boundary, "oracle": "pass"})).unwrap();
            }
            if (cycle + 1) % 100 == 0 {
                eprintln!(
                    "encrypted={encrypted}: {}/{cycles} physical kills and full oracle checks passed",
                    cycle + 1
                );
            }
        }
    }
}

#[cfg(unix)]
fn campaign_edges(inflight: bool) -> RelateBatchRequest {
    RelateBatchRequest {
        edges: (0..50)
            .map(|ordinal| RelateRequest {
                source_point_id: "document-1".into(),
                target_point_id: "source-1".into(),
                edge_type: "cites".into(),
                properties: json!({"campaign_ordinal": ordinal + if inflight {100} else {0}}),
                scope: GraphRelationScope::Local,
                idempotency_key: None,
            })
            .collect(),
        idempotency_key: Some(
            if inflight {
                "campaign-inflight"
            } else {
                "campaign-acknowledged"
            }
            .into(),
        ),
    }
}

#[cfg(unix)]
fn copy_campaign_fixture(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_campaign_fixture(&entry.path(), &target);
        } else {
            assert!(entry.file_type().unwrap().is_file());
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn atomic_write_is_old_or_new_at_every_crash_boundary() {
    if child_mode("atomic-crash") {
        let target = required_path("CHIRONDB_CRASH_TARGET");
        let _ = fs_util::atomic_write(&target, b"new-value");
        return;
    }

    for boundary in [
        "atomic.after_temp_sync",
        "atomic.after_rename_before_dir_sync",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("state");
        fs::write(&target, b"old-value").unwrap();
        assert_crashed(run_child(
            "atomic_write_is_old_or_new_at_every_crash_boundary",
            "atomic-crash",
            boundary,
            &[("CHIRONDB_CRASH_TARGET", &target)],
        ));
        let bytes = fs::read(&target).unwrap();
        assert!(bytes == b"old-value" || bytes == b"new-value");
    }
}

#[test]
fn injected_fsync_errors_never_publish_unacknowledged_temp_data() {
    if child_mode("atomic-error") {
        let target = required_path("CHIRONDB_CRASH_TARGET");
        assert!(fs_util::atomic_write(&target, b"new-value").is_err());
        return;
    }

    for boundary in ["atomic.before_temp_sync", "atomic.after_temp_sync"] {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("state");
        fs::write(&target, b"old-value").unwrap();
        assert_succeeded(run_error_child(
            "injected_fsync_errors_never_publish_unacknowledged_temp_data",
            "atomic-error",
            boundary,
            &[("CHIRONDB_CRASH_TARGET", &target)],
        ));
        assert_eq!(fs::read(&target).unwrap(), b"old-value");
    }
}

/// Folders whose own manifest lists their files.
fn find_bundles(root: &Path, found: &mut Vec<PathBuf>) {
    if root.join("manifest.gdx").exists() || root.join("wal.manifest.json").exists() {
        found.push(root.to_path_buf());
    }
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            find_bundles(&path, found);
        }
    }
}

/// The committed transactions, without the positions that encryption changes.
fn journal_entries(data_dir: &Path) -> String {
    let records = chirondb_core::wal::Wal::load(&data_dir.join("transactions/journal")).unwrap();
    assert!(!records.is_empty());
    let entries: Vec<_> = records
        .iter()
        .map(|record| (record.unix_ms, &record.entry))
        .collect();
    serde_json::to_string(&entries).unwrap()
}

#[test]
fn encryption_migration_resumes_from_every_publication_boundary() {
    if child_mode("migration") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let keyring = Keyring::load(required_path("CHIRONDB_KEYRING")).unwrap();
        let _ = storage_layout::migrate_encryption(&data_dir, &keyring);
        return;
    }
    if child_mode("migration-verify") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let keyring = Keyring::load(required_path("CHIRONDB_KEYRING")).unwrap();
        encryption::install_process_keyring(keyring, true).unwrap();
        assert_eq!(
            journal_entries(&data_dir),
            fs::read_to_string(required_path("CHIRONDB_JOURNAL_ENTRIES")).unwrap()
        );
        let db = Db::open(&data_dir).unwrap();
        let selected = db
            .execute_sql(SqlExecutionRequest {
                statements: vec![SqlStatementRequest {
                    sql: "SELECT id, title FROM documents WHERE id = 'doc-1'".into(),
                    parameters: vec![],
                }],
                idempotency_key: None,
                retry_id: None,
            })
            .unwrap();
        assert!(matches!(
            &selected.results[0],
            SqlResult::Rows { rows, .. }
                if rows == &vec![vec![
                    RelationalValue::Text("doc-1".into()),
                    RelationalValue::Text("Atomic knowledge".into()),
                ]]
        ));
        let scope = TenantScope::tenant("migration-reader", "acme");
        assert_eq!(
            db.get_points_scoped("chunks", &["chunk-1".into(), "source-1".into()], &scope)
                .unwrap()
                .len(),
            2
        );
        let traversal = db
            .traverse_scoped(
                "chunks",
                GraphTraverseRequest {
                    anchors: vec!["chunk-1".into()],
                    edge_types: vec!["cites".into()],
                    direction: GraphDirection::Outgoing,
                    node_filter: None,
                    edge_filter: None,
                    budget: TraversalBudget {
                        max_depth: 1,
                        ..TraversalBudget::default()
                    },
                },
                &scope,
            )
            .unwrap();
        assert!(
            traversal
                .nodes
                .iter()
                .any(|node| node.point_id == "source-1")
        );
        return;
    }

    for boundary in [
        "migration.after_copy_journal",
        "migration.after_copy",
        "migration.after_encrypted_sync",
        "migration.after_generation_publish",
        "migration.before_current_switch",
        "migration.after_current_switch",
        "migration.after_journal_retired",
        "migration.after_journal_publish",
        "migration.before_journal_delete",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        prepare_database(&data_dir, "old-point");
        {
            let db = Db::open(&data_dir).unwrap();
            let scope = TenantScope::tenant("migration-writer", "acme");
            let mut chunks = collection_config();
            chunks.name = "chunks".into();
            db.create_collection(chunks).unwrap();
            db.set_graph_lifecycle_scoped("chunks", true, true, &scope)
                .unwrap();
            db.configure_edge_type_scoped(
                "chunks",
                ConfigureEdgeTypeRequest {
                    name: "cites".into(),
                    weight_property: None,
                },
                true,
                &scope,
            )
            .unwrap();
            db.execute_sql(SqlExecutionRequest {
                statements: vec![SqlStatementRequest {
                    sql: "CREATE TABLE documents (id TEXT PRIMARY KEY, title TEXT NOT NULL)".into(),
                    parameters: vec![],
                }],
                idempotency_key: None,
                retry_id: None,
            })
            .unwrap();
            db.execute_multimodel_transaction(
                MultiModelTransactionRequest {
                    sql: SqlExecutionRequest {
                        statements: vec![SqlStatementRequest {
                            sql: "INSERT INTO documents (id, title) VALUES ('doc-1', 'Atomic knowledge')".into(),
                            parameters: vec![],
                        }],
                        idempotency_key: Some("migration-doc-1".into()),
                        retry_id: None,
                    },
                    collection: "chunks".into(),
                    points: vec![point("chunk-1"), point("source-1")],
                    point_deletes: vec![],
                    relations: vec![RelateRequest {
                        source_point_id: "chunk-1".into(),
                        target_point_id: "source-1".into(),
                        edge_type: "cites".into(),
                        properties: json!({"kind": "source"}),
                        scope: GraphRelationScope::Local,
                        idempotency_key: None,
                    }],
                    edge_deletes: vec![],
                    edge_updates: vec![],
                },
                &scope,
                &audit::AuditContext::embedded(),
            )
            .unwrap();
            db.prepare_encryption_migration().unwrap();
        }
        let keyring_path = temp.path().join("keyring.json");
        write_keyring(&keyring_path, "key-new1");
        let keyring = Keyring::load(&keyring_path).unwrap();
        let entries_path = temp.path().join("journal-entries.json");
        fs::write(&entries_path, journal_entries(&data_dir)).unwrap();
        let before = storage_layout::resolve(&data_dir).unwrap();
        let before_digest =
            encryption::logical_tree_digest(&before.active_root, Some(&keyring)).unwrap();
        // Left by an earlier killed server; startup does not clean these folders.
        let mut bundles = Vec::new();
        find_bundles(&before.active_root, &mut bundles);
        for dir in bundles {
            fs::write(
                dir.join(".old.gdx.00000000-0000-4000-8000-000000000002.tmp"),
                b"half",
            )
            .unwrap();
        }

        assert_crashed(run_child(
            "encryption_migration_resumes_from_every_publication_boundary",
            "migration",
            boundary,
            &[
                ("CHIRONDB_DATA_DIR", &data_dir),
                ("CHIRONDB_KEYRING", &keyring_path),
            ],
        ));

        let interrupted = storage_layout::resolve(&data_dir).unwrap();
        if matches!(
            boundary,
            "migration.after_current_switch"
                | "migration.after_journal_retired"
                | "migration.after_journal_publish"
                | "migration.before_journal_delete"
        ) {
            assert_ne!(interrupted.generation, before.generation, "{boundary}");
        } else {
            assert_eq!(interrupted.generation, before.generation, "{boundary}");
        }
        assert_eq!(
            encryption::logical_tree_digest(&interrupted.active_root, Some(&keyring)).unwrap(),
            before_digest,
            "active generation changed logically at {boundary}"
        );
        // What a kill inside an atomic write leaves, in the staged copy or, once
        // that is active, in the previous generation.
        let rewritten = match boundary {
            "migration.after_copy" => fs::read_dir(data_dir.join(storage_layout::GENERATIONS_DIR))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.to_string_lossy().ends_with(".encryption-staging")),
            "migration.after_current_switch" => Some(before.active_root.clone()),
            _ => None,
        };
        if let Some(root) = rewritten {
            let mut bundles = Vec::new();
            find_bundles(&root, &mut bundles);
            assert!(!bundles.is_empty(), "{boundary}");
            for dir in bundles.iter().chain([&root]) {
                fs::write(
                    dir.join(".half.json.00000000-0000-4000-8000-000000000001.tmp"),
                    b"CHIRENC1",
                )
                .unwrap();
            }
        }
        if boundary == "migration.before_journal_delete" {
            // A kill inside the delete leaves a copy that cannot be read.
            let retired = fs::read_dir(data_dir.join("transactions"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.to_string_lossy().contains("/.journal-"))
                .unwrap();
            for segment in fs::read_dir(retired).unwrap() {
                fs::write(segment.unwrap().path(), b"cut").unwrap();
            }
        }
        let migration = storage_layout::migrate_encryption(&data_dir, &keyring)
            .unwrap_or_else(|error| panic!("{boundary}: {error}"));
        assert_eq!(
            storage_layout::resolve(&data_dir)
                .unwrap()
                .generation
                .as_deref(),
            Some(migration.active_generation.as_str())
        );
        let report = encryption::verify_tree(&keyring, &data_dir).unwrap();
        assert_eq!(report.plaintext_files, 0, "boundary {boundary}");
        assert!(report.encrypted_files > 0, "boundary {boundary}");
        assert!(!data_dir.join(".generation-migration.json").exists());
        assert!(
            fs::read_dir(data_dir.join("transactions"))
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".journal-")),
            "journal copy left behind at {boundary}"
        );
        assert_succeeded(run_child(
            "encryption_migration_resumes_from_every_publication_boundary",
            "migration-verify",
            "none",
            &[
                ("CHIRONDB_JOURNAL_ENTRIES", &entries_path),
                ("CHIRONDB_DATA_DIR", &data_dir),
                ("CHIRONDB_KEYRING", &keyring_path),
            ],
        ));
    }
}

#[test]
fn key_rotation_resumes_before_and_after_tree_verification() {
    if child_mode("rotation") {
        let root = required_path("CHIRONDB_DATA_DIR");
        let keyring = Keyring::load(required_path("CHIRONDB_KEYRING")).unwrap();
        let _ = encryption::rewrap_tree_resumable(&keyring, &root);
        return;
    }

    for boundary in ["rotation.after_journal", "rotation.after_verify"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let old_keyring_path = temp.path().join("old.json");
        let new_keyring_path = temp.path().join("new.json");
        write_keyring(&old_keyring_path, "key-old1");
        write_keyring(&new_keyring_path, "key-new1");
        let old_keyring = Keyring::load(&old_keyring_path).unwrap();
        let envelope =
            encryption::encrypt_bytes(&old_keyring, FileType::Metadata, b"rotation-secret")
                .unwrap();
        fs_util::atomic_write(&root.join("catalog.json"), &envelope).unwrap();

        assert_crashed(run_child(
            "key_rotation_resumes_before_and_after_tree_verification",
            "rotation",
            boundary,
            &[
                ("CHIRONDB_DATA_DIR", &root),
                ("CHIRONDB_KEYRING", &new_keyring_path),
            ],
        ));

        let new_keyring = Keyring::load(&new_keyring_path).unwrap();
        encryption::rewrap_tree_resumable(&new_keyring, &root).unwrap();
        encryption::verify_tree(&new_keyring, &root).unwrap();
        assert_eq!(
            encryption::referenced_key_ids(&root).unwrap(),
            ["key-new1".to_string()].into_iter().collect()
        );
        assert!(!root.join(".key-rotation.json").exists());
    }
}

#[cfg(unix)]
#[test]
fn interrupted_rotation_blocks_db_start_and_resumes_with_old_key_retired() {
    const TEST: &str = "interrupted_rotation_blocks_db_start_and_resumes_with_old_key_retired";
    if std::env::var_os(CHILD_MODE).is_some() {
        let data = required_path("CHIRONDB_DATA_DIR");
        let keys = Keyring::load(required_path("CHIRONDB_KEYRING")).unwrap();
        if child_mode("rotation-db-rotate") {
            encryption::rewrap_tree_resumable(&keys, &data).unwrap();
        } else {
            encryption::install_process_keyring(keys, true).unwrap();
            if child_mode("rotation-db-init") {
                prepare_database(&data, "old-point");
            } else if child_mode("rotation-db-blocked") {
                let Err(error) = Db::open(&data) else {
                    panic!("rotation allowed startup");
                };
                assert!(error.to_string().contains("resume offline"), "{error}");
            } else {
                let db = Db::open(&data).unwrap();
                let points = db.get_points("docs", &["old-point".into()]).unwrap();
                assert_eq!(points.len(), 1);
                assert_eq!(points[0].vector, [1.0, 2.0]);
            }
        }
        return;
    }
    for boundary in ["rotation.after_journal", "rotation.after_verify"] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        let old = temp.path().join("old.json");
        let new = temp.path().join("new.json");
        let only_new = temp.path().join("only-new.json");
        write_keyring(&old, "key-old1");
        write_keyring(&new, "key-new1");
        write_keyring(&only_new, "key-new1");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&only_new).unwrap()).unwrap();
        value["keys"]
            .as_array_mut()
            .unwrap()
            .retain(|key| key["id"] == "key-new1");
        fs::write(&only_new, serde_json::to_vec(&value).unwrap()).unwrap();
        assert_succeeded(run_child(
            TEST,
            "rotation-db-init",
            "unused",
            &[("CHIRONDB_DATA_DIR", &data), ("CHIRONDB_KEYRING", &old)],
        ));
        assert_sigkilled(run_sigkill_child(
            TEST,
            "rotation-db-rotate",
            boundary,
            &temp.path().join("marker"),
            &[("CHIRONDB_DATA_DIR", &data), ("CHIRONDB_KEYRING", &new)],
            &[],
        ));
        let keys = Keyring::load(&new).unwrap();
        let before = encryption::logical_tree_digest(&data, Some(&keys)).unwrap();
        assert_succeeded(run_child(
            TEST,
            "rotation-db-blocked",
            "unused",
            &[("CHIRONDB_DATA_DIR", &data), ("CHIRONDB_KEYRING", &old)],
        ));
        assert_eq!(
            before,
            encryption::logical_tree_digest(&data, Some(&keys)).unwrap()
        );
        encryption::rewrap_tree_resumable(&keys, &data).unwrap();
        assert_eq!(
            encryption::referenced_key_ids(&data).unwrap(),
            ["key-new1".to_string()].into_iter().collect()
        );
        assert_succeeded(run_child(
            TEST,
            "rotation-db-verify",
            "unused",
            &[
                ("CHIRONDB_DATA_DIR", &data),
                ("CHIRONDB_KEYRING", &only_new),
            ],
        ));
    }
}

#[test]
fn restore_restart_observes_only_complete_old_or_new_generation() {
    if child_mode("restore") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let snapshot = required_path("CHIRONDB_SNAPSHOT_DIR");
        let db = Db::open(&data_dir).unwrap();
        let _ = db.restore(&snapshot);
        return;
    }

    for (boundary, expected_id) in [
        ("restore.after_copy_journal", "old-point"),
        ("restore.after_snapshot_copy", "old-point"),
        // The staged generation is fully synced and journaled before these
        // boundaries, so startup deterministically completes the install.
        ("restore.after_generation_sync", "new-point"),
        ("restore.before_current_switch", "new-point"),
        ("restore.after_current_switch", "new-point"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("live");
        let seed_dir = temp.path().join("seed");
        let snapshot_dir = temp.path().join("snapshot");
        prepare_database(&data_dir, "old-point");
        prepare_database(&seed_dir, "new-point");
        {
            let seed = Db::open(&seed_dir).unwrap();
            seed.snapshot(&snapshot_dir).unwrap();
        }

        assert_crashed(run_child(
            "restore_restart_observes_only_complete_old_or_new_generation",
            "restore",
            boundary,
            &[
                ("CHIRONDB_DATA_DIR", &data_dir),
                ("CHIRONDB_SNAPSHOT_DIR", &snapshot_dir),
            ],
        ));

        let reopened = Db::open(&data_dir).unwrap();
        let ids = ["old-point".to_string(), "new-point".to_string()];
        let points = reopened.get_points("docs", &ids).unwrap();
        assert_eq!(points.len(), 1, "boundary {boundary}");
        assert_eq!(points[0].id, expected_id, "boundary {boundary}");
        let layout = storage_layout::resolve(&data_dir).unwrap();
        assert!(layout.active_root.join("catalog.json").is_file());
    }
}

#[test]
fn restore_rollback_killed_while_deleting_keeps_the_previous_generation() {
    const TEST: &str = "restore_rollback_killed_while_deleting_keeps_the_previous_generation";
    if std::env::var_os(CHILD_MODE).is_some() {
        let db = Db::open(required_path("CHIRONDB_DATA_DIR")).unwrap();
        if child_mode("rollback-restore") {
            let _ = db.restore(required_path("CHIRONDB_SNAPSHOT_DIR"));
        }
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("live");
    let snapshot = temp.path().join("snapshot");
    prepare_database(&data, "old-point");
    Db::open(&data).unwrap().snapshot(&snapshot).unwrap();
    let previous = storage_layout::resolve(&data).unwrap().active_root;
    let paths = [
        ("CHIRONDB_DATA_DIR", data.as_path()),
        ("CHIRONDB_SNAPSHOT_DIR", &snapshot),
    ];
    let switched = "restore.after_current_switch";
    assert_crashed(run_child(TEST, "rollback-restore", switched, &paths));
    let installed = storage_layout::resolve(&data).unwrap().active_root;
    assert_ne!(installed, previous);
    fs::write(installed.join("collections/docs/segments.json"), "damaged").unwrap();

    // Startup returns to the previous generation and is killed while it
    // deletes the damaged one, whose catalog is already gone.
    let deleting = "restore.before_rollback_delete";
    assert_crashed(run_child(TEST, "rollback-open", deleting, &paths));
    let abandoned = fs::read_dir(data.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| *path != previous)
        .unwrap();
    fs::remove_file(abandoned.join("catalog.json")).unwrap();

    let db = Db::open(&data).unwrap();
    let points = db.get_points("docs", &["old-point".into()]).unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(
        storage_layout::resolve(&data).unwrap().active_root,
        previous
    );
    assert!(!abandoned.exists());
    assert!(!data.join(".chirondb-restore.journal").exists());
}

#[test]
fn encrypted_database_reopens_after_a_restore_killed_while_copying() {
    const TEST: &str = "encrypted_database_reopens_after_a_restore_killed_while_copying";
    if std::env::var_os(CHILD_MODE).is_some() {
        let data = required_path("CHIRONDB_DATA_DIR");
        let keys = Keyring::load(required_path("CHIRONDB_KEYRING")).unwrap();
        encryption::install_process_keyring(keys, true).unwrap();
        if child_mode("encrypted-restore") {
            let snapshot = required_path("CHIRONDB_SNAPSHOT_DIR");
            prepare_database(&data, "old-point");
            let db = Db::open(&data).unwrap();
            db.snapshot(&snapshot).unwrap();
            let _ = db.restore(&snapshot);
        } else {
            let db = Db::open(&data).unwrap();
            let points = db.get_points("docs", &["old-point".into()]).unwrap();
            assert_eq!(points.len(), 1);
        }
        return;
    }

    for boundary in [
        "restore.after_copy_journal",
        "restore.after_snapshot_copy",
        "restore.after_generation_sync",
        "restore.after_current_switch",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("live");
        let snapshot = temp.path().join("snapshot");
        let keyring = temp.path().join("keyring.json");
        write_keyring(&keyring, "key-new1");
        let paths = [
            ("CHIRONDB_DATA_DIR", data.as_path()),
            ("CHIRONDB_SNAPSHOT_DIR", &snapshot),
            ("CHIRONDB_KEYRING", &keyring),
        ];
        assert_crashed(run_child(TEST, "encrypted-restore", boundary, &paths));
        assert!(data.join(".chirondb-restore.journal").is_file());
        if boundary == "restore.after_snapshot_copy" {
            // A kill during the copy leaves a staged file only half written.
            let staging = fs::read_dir(data.join("generations"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.to_string_lossy().ends_with(".restore-staging"))
                .unwrap();
            let copied = fs::File::options()
                .write(true)
                .open(staging.join("catalog.json"))
                .unwrap();
            let length = copied.metadata().unwrap().len();
            copied.set_len(length / 2).unwrap();
        }
        assert_succeeded(run_child(TEST, "encrypted-reopen", "none", &paths));
        assert!(!data.join(".chirondb-restore.journal").exists());
        assert_eq!(fs::read_dir(data.join("generations")).unwrap().count(), 1);
        let keys = Keyring::load(&keyring).unwrap();
        encryption::verify_tree(&keys, &data).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn sql_vector_graph_restore_survives_real_sigkill_and_subsequent_commits() {
    if child_mode("restore-sql-control") {
        let db = Db::open(required_path("CHIRONDB_DATA_DIR")).unwrap();
        let _ = db.restore(required_path("CHIRONDB_SNAPSHOT_DIR"));
        return;
    }

    for generation in [false, true] {
        for (boundary, expected) in [
            ("restore.after_relational_validation", vec![1, 2]),
            ("restore.before_relational_publication", vec![1]),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let data = temp.path().join("live");
            let snapshot = temp.path().join("snapshot");
            if generation {
                storage_layout::initialize_empty(&data).unwrap();
            }
            {
                let db = Db::open(&data).unwrap();
                db.create_collection(collection_config()).unwrap();
                let scope = TenantScope::tenant("restore-writer", "acme");
                db.set_graph_lifecycle_scoped("docs", true, true, &scope)
                    .unwrap();
                db.configure_edge_type_scoped(
                    "docs",
                    ConfigureEdgeTypeRequest {
                        name: "cites".into(),
                        weight_property: None,
                    },
                    true,
                    &scope,
                )
                .unwrap();
                restore_sql(&db, "CREATE TABLE documents (id BIGINT PRIMARY KEY)");
                restore_knowledge(&db, 1);
                db.snapshot(&snapshot).unwrap();
                restore_knowledge(&db, 2);
            }
            assert_sigkilled(run_sigkill_child(
                "sql_vector_graph_restore_survives_real_sigkill_and_subsequent_commits",
                "restore-sql-control",
                boundary,
                &temp.path().join("marker"),
                &[
                    ("CHIRONDB_DATA_DIR", &data),
                    ("CHIRONDB_SNAPSHOT_DIR", &snapshot),
                ],
                &[],
            ));
            let db = Db::open(&data).unwrap();
            assert_restored_knowledge(&db, &expected);
            restore_knowledge(&db, 3);
            drop(db);
            let mut acknowledged = expected;
            acknowledged.push(3);
            assert_restored_knowledge(&Db::open(&data).unwrap(), &acknowledged);
        }
    }
}

#[cfg(unix)]
fn restore_sql(db: &Db, sql: &str) -> chirondb_core::SqlExecutionResponse {
    db.execute_sql(SqlExecutionRequest {
        statements: vec![SqlStatementRequest {
            sql: sql.into(),
            parameters: vec![],
        }],
        idempotency_key: None,
        retry_id: None,
    })
    .unwrap()
}

#[cfg(unix)]
fn restore_knowledge(db: &Db, id: i64) {
    let response = db
        .execute_multimodel_transaction(
            MultiModelTransactionRequest {
                sql: SqlExecutionRequest {
                    statements: vec![SqlStatementRequest {
                        sql: format!("INSERT INTO documents (id) VALUES ({id})"),
                        parameters: vec![],
                    }],
                    idempotency_key: Some(format!("restore-document-{id}")),
                    retry_id: None,
                },
                collection: "docs".into(),
                points: vec![
                    point(&format!("document-{id}")),
                    point(&format!("source-{id}")),
                ],
                point_deletes: vec![],
                relations: vec![RelateRequest {
                    source_point_id: format!("document-{id}"),
                    target_point_id: format!("source-{id}"),
                    edge_type: "cites".into(),
                    properties: json!({"source": id}),
                    scope: GraphRelationScope::Local,
                    idempotency_key: None,
                }],
                edge_deletes: vec![],
                edge_updates: vec![],
            },
            &TenantScope::tenant("restore-writer", "acme"),
            &audit::AuditContext::embedded(),
        )
        .unwrap();
    assert!(response.sql.committed);
}

#[cfg(unix)]
fn assert_restored_knowledge(db: &Db, expected: &[i64]) {
    let response = restore_sql(db, "SELECT id FROM documents ORDER BY id");
    let rows = expected
        .iter()
        .map(|id| vec![RelationalValue::Integer(*id)])
        .collect::<Vec<_>>();
    assert!(
        matches!(&response.results[0], SqlResult::Rows { rows: actual, .. } if actual == &rows)
    );
    assert_eq!(db.count("docs", None).unwrap().count, expected.len() * 2);
    let scope = TenantScope::tenant("restore-reader", "acme");
    for id in expected {
        assert_eq!(
            db.get_points_scoped(
                "docs",
                &[format!("document-{id}"), format!("source-{id}")],
                &scope
            )
            .unwrap()
            .len(),
            2
        );
        let traversal = db
            .traverse_scoped(
                "docs",
                GraphTraverseRequest {
                    anchors: vec![format!("document-{id}")],
                    edge_types: vec!["cites".into()],
                    direction: GraphDirection::Outgoing,
                    node_filter: None,
                    edge_filter: None,
                    budget: TraversalBudget {
                        max_depth: 1,
                        ..TraversalBudget::default()
                    },
                },
                &scope,
            )
            .unwrap();
        assert!(
            traversal
                .nodes
                .iter()
                .any(|node| node.point_id == format!("source-{id}"))
        );
    }
}

#[cfg(unix)]
#[test]
fn wait_true_write_survives_real_sigkill_after_durable_boundary() {
    if child_mode("acknowledged-upsert") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let db = Db::open(&data_dir).unwrap();
        let _ = db.upsert("docs", vec![point("acked-point")]);
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join("data");
    prepare_database(&data_dir, "old-point");
    let marker = temp.path().join("acknowledged.marker");
    assert_sigkilled(run_sigkill_child(
        "wait_true_write_survives_real_sigkill_after_durable_boundary",
        "acknowledged-upsert",
        "db.after_upsert_durable",
        &marker,
        &[("CHIRONDB_DATA_DIR", &data_dir)],
        &[],
    ));

    let reopened = Db::open(&data_dir).unwrap();
    let points = reopened
        .get_points("docs", &["acked-point".to_string()])
        .unwrap();
    assert_eq!(points.len(), 1);
}

#[cfg(unix)]
#[test]
fn wal_append_and_rotation_are_recoverable_after_real_sigkill() {
    if child_mode("wal-append") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let db = Db::open(&data_dir).unwrap();
        let _ = db.upsert("docs", vec![point("new-point")]);
        return;
    }
    if child_mode("wal-rotation") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let db = Db::open(&data_dir).unwrap();
        db.upsert("docs", vec![point("rotation-first")]).unwrap();
        let _ = db.upsert("docs", vec![point("rotation-second")]);
        return;
    }

    for boundary in ["wal.after_record_write", "wal.after_sync"] {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        prepare_database(&data_dir, "old-point");
        let marker = temp.path().join("wal.marker");
        assert_sigkilled(run_sigkill_child(
            "wal_append_and_rotation_are_recoverable_after_real_sigkill",
            "wal-append",
            boundary,
            &marker,
            &[("CHIRONDB_DATA_DIR", &data_dir)],
            &[],
        ));
        let reopened = Db::open(&data_dir).unwrap();
        let count = reopened.count("docs", None).unwrap().count;
        assert!((1..=2).contains(&count), "boundary {boundary}");
    }

    for boundary in [
        "wal_rotation.after_old_sync",
        "wal_rotation.after_new_sync",
        "wal_rotation.after_directory_sync",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        prepare_database(&data_dir, "old-point");
        let marker = temp.path().join("rotation.marker");
        assert_sigkilled(run_sigkill_child(
            "wal_append_and_rotation_are_recoverable_after_real_sigkill",
            "wal-rotation",
            boundary,
            &marker,
            &[("CHIRONDB_DATA_DIR", &data_dir)],
            &[("CHIRONDB_TEST_WAL_SEGMENT_BYTES", "256")],
        ));
        let reopened = Db::open(&data_dir).unwrap();
        let ids = ["old-point".to_string(), "rotation-first".to_string()];
        assert_eq!(
            reopened.get_points("docs", &ids).unwrap().len(),
            2,
            "boundary {boundary}"
        );
    }
}

#[cfg(unix)]
#[test]
fn compaction_and_wal_archive_survive_real_sigkill_at_every_publication_boundary() {
    if child_mode("compaction") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let db = Db::open(&data_dir).unwrap();
        db.upsert("docs", vec![point("new-point")]).unwrap();
        let _ = db.compact_collection("docs");
        return;
    }

    for boundary in [
        "compaction.after_segment_sync",
        "compaction.after_wal_sync",
        "compaction.after_manifest",
        "compaction.after_checkpoint",
        "wal_archive.after_staging_sync",
        "wal_archive.after_publish_before_dir_sync",
        "wal_archive.after_publish_sync",
        "wal_archive.after_reset",
        "compaction.after_archive",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        prepare_database(&data_dir, "old-point");
        let marker = temp.path().join("compaction.marker");
        assert_sigkilled(run_sigkill_child(
            "compaction_and_wal_archive_survive_real_sigkill_at_every_publication_boundary",
            "compaction",
            boundary,
            &marker,
            &[("CHIRONDB_DATA_DIR", &data_dir)],
            &[],
        ));

        let reopened = Db::open(&data_dir).unwrap();
        let ids = ["old-point".to_string(), "new-point".to_string()];
        assert_eq!(
            reopened.get_points("docs", &ids).unwrap().len(),
            2,
            "boundary {boundary}"
        );
        assert_eq!(reopened.count("docs", None).unwrap().count, 2);
    }
}

#[cfg(unix)]
#[test]
fn cell_checkpointed_compaction_resumes_after_real_sigkill() {
    if child_mode("resumable-cell-compaction") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let db = Db::open(&data_dir).unwrap();
        db.upsert("docs", vec![point("new-point")]).unwrap();
        let _ = db.compact_collection("docs");
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join("data");
    prepare_database(&data_dir, "old-point");
    let marker = temp.path().join("resumable-cell.marker");
    assert_sigkilled(run_sigkill_child(
        "cell_checkpointed_compaction_resumes_after_real_sigkill",
        "resumable-cell-compaction",
        "seal.after_vamana_cell",
        &marker,
        &[("CHIRONDB_DATA_DIR", &data_dir)],
        &[],
    ));

    let reopened = Db::open(&data_dir).unwrap();
    assert_eq!(reopened.count("docs", None).unwrap().count, 2);
    reopened
        .compact_collection("docs")
        .expect("cell-checkpointed build must resume after SIGKILL");
    assert_eq!(reopened.count("docs", None).unwrap().count, 2);
}

#[cfg(unix)]
#[test]
fn snapshot_marker_never_publishes_a_partial_snapshot_after_real_sigkill() {
    if child_mode("snapshot") {
        let data_dir = required_path("CHIRONDB_DATA_DIR");
        let snapshot = required_path("CHIRONDB_SNAPSHOT_DIR");
        let db = Db::open(&data_dir).unwrap();
        let _ = db.snapshot(&snapshot);
        return;
    }

    for (boundary, published) in [
        ("snapshot.after_tree_sync", false),
        ("snapshot.after_marker_sync", false),
        ("snapshot.after_publish_sync", true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let snapshot = temp.path().join("snapshot");
        prepare_database(&data_dir, "old-point");
        let marker = temp.path().join("snapshot.marker");
        assert_sigkilled(run_sigkill_child(
            "snapshot_marker_never_publishes_a_partial_snapshot_after_real_sigkill",
            "snapshot",
            boundary,
            &marker,
            &[
                ("CHIRONDB_DATA_DIR", &data_dir),
                ("CHIRONDB_SNAPSHOT_DIR", &snapshot),
            ],
            &[],
        ));
        let snapshot_marker = chirondb_core::snapshot::read_snapshot_marker(&snapshot).unwrap();
        assert_eq!(snapshot_marker.is_some(), published, "boundary {boundary}");
        if published {
            let restore_dir = temp.path().join("restore");
            prepare_database(&restore_dir, "replace-me");
            let restored = Db::open(&restore_dir).unwrap();
            restored.restore(&snapshot).unwrap();
            assert_eq!(
                restored
                    .get_points("docs", &["old-point".to_string()])
                    .unwrap()
                    .len(),
                1
            );
        }
    }
}

#[test]
fn snapshot_holds_sql_commits_until_its_tree_is_published() {
    if child_mode("snapshot-sql-barrier") {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        storage_layout::initialize_empty(&data_dir).unwrap();
        let db = Db::open(&data_dir).unwrap();
        db.execute_sql(SqlExecutionRequest {
            statements: vec![SqlStatementRequest {
                sql: "CREATE TABLE receipts (id BIGINT PRIMARY KEY)".into(),
                parameters: vec![],
            }],
            idempotency_key: None,
            retry_id: None,
        })
        .unwrap();
        let snapshot = temp.path().join("snapshot");
        let snapshot_db = db.clone();
        let snapshot_path = snapshot.clone();
        let copying = thread::spawn(move || snapshot_db.snapshot(&snapshot_path));
        let marker = required_path("CHIRONDB_FAILPOINT_MARKER");
        let deadline = Instant::now() + Duration::from_secs(30);
        while !marker.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(marker.exists(), "snapshot did not reach publication pause");
        let writer_db = db.clone();
        let (sent, received) = mpsc::channel();
        let writer = thread::spawn(move || {
            sent.send(writer_db.execute_sql(SqlExecutionRequest {
                statements: vec![SqlStatementRequest {
                    sql: "INSERT INTO receipts (id) VALUES (1)".into(),
                    parameters: vec![],
                }],
                idempotency_key: None,
                retry_id: None,
            }))
            .unwrap();
        });
        let committed_during_snapshot = received.recv_timeout(Duration::from_millis(250)).is_ok();
        fs::write(required_path("CHIRONDB_FAILPOINT_RELEASE"), b"release").unwrap();
        copying.join().unwrap().unwrap();
        writer.join().unwrap();
        if !committed_during_snapshot {
            received
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
        }
        assert!(
            !committed_during_snapshot,
            "SQL commit bypassed the snapshot publication barrier"
        );
        let snapshot_db = Db::open(&snapshot).unwrap();
        let selected = snapshot_db
            .execute_sql(SqlExecutionRequest {
                statements: vec![SqlStatementRequest {
                    sql: "SELECT id FROM receipts".into(),
                    parameters: vec![],
                }],
                idempotency_key: None,
                retry_id: None,
            })
            .unwrap();
        assert!(matches!(&selected.results[0], SqlResult::Rows { rows, .. } if rows.is_empty()));
        let live = db
            .execute_sql(SqlExecutionRequest {
                statements: vec![SqlStatementRequest {
                    sql: "SELECT id FROM receipts".into(),
                    parameters: vec![],
                }],
                idempotency_key: None,
                retry_id: None,
            })
            .unwrap();
        assert!(matches!(&live.results[0], SqlResult::Rows { rows, .. } if rows.len() == 1));
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("snapshot.marker");
    let release = temp.path().join("snapshot.release");
    assert_succeeded(run_child_with_action(
        "snapshot_holds_sql_commits_until_its_tree_is_published",
        "snapshot-sql-barrier",
        "pause",
        "snapshot.after_tree_sync",
        &[
            ("CHIRONDB_FAILPOINT_MARKER", &marker),
            ("CHIRONDB_FAILPOINT_RELEASE", &release),
        ],
    ));
}

// Match the ML publisher's numeric width and 400-row statement batches, then
// crash at the journal decision boundary. The previous generation must survive
// an uncommitted replacement; a committed replacement must recover in full.
#[cfg(unix)]
#[test]
fn ml_sized_sql_publication_recovers_old_or_complete_generation() {
    const TEST: &str = "ml_sized_sql_publication_recovers_old_or_complete_generation";
    const COUNT: i64 = 6023;
    if child_mode(TEST) {
        let db = Db::open(required_path("CHIRON_ML_CRASH_DATA")).unwrap();
        let mut statements = vec![SqlStatementRequest {
            sql: "DELETE FROM publication".into(),
            parameters: vec![],
        }];
        for start in (0..COUNT).step_by(400) {
            let tuples = (start..(start + 400).min(COUNT))
                .map(|id| {
                    let values = std::iter::once(id.to_string())
                        .chain((1..17).map(|column| format!("{}.25", id + column)))
                        .collect::<Vec<_>>()
                        .join(",");
                    format!("({values})")
                })
                .collect::<Vec<_>>()
                .join(",");
            statements.push(SqlStatementRequest {
                sql: format!("INSERT INTO publication VALUES {tuples}"),
                parameters: vec![],
            });
        }
        db.execute_sql(SqlExecutionRequest {
            statements,
            idempotency_key: Some("ml-publication-replacement".into()),
            retry_id: None,
        })
        .unwrap();
        panic!("publication must stop at its injected boundary");
    }
    for (boundary, committed) in [
        ("transaction.before_prepare", false),
        ("transaction.after_prepare", false),
        ("transaction.before_commit", false),
        ("transaction.after_commit", true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        {
            let db = Db::open(temp.path()).unwrap();
            let columns = (1..17)
                .map(|column| format!("value_{column} DOUBLE PRECISION"))
                .collect::<Vec<_>>()
                .join(",");
            restore_sql(
                &db,
                &format!("CREATE TABLE publication (id BIGINT PRIMARY KEY, {columns})"),
            );
            restore_sql(
                &db,
                &format!(
                    "INSERT INTO publication VALUES (-1,{})",
                    ["0"; 16].join(",")
                ),
            );
        }
        assert_crashed(run_child(
            TEST,
            TEST,
            boundary,
            &[("CHIRON_ML_CRASH_DATA", temp.path())],
        ));
        for restart in 0..2 {
            eprintln!("publication recovery {boundary}, restart {restart}");
            let db = Db::open(temp.path()).unwrap();
            let mut actual = Vec::new();
            for offset in (0..COUNT).step_by(512) {
                let response = restore_sql(
                    &db,
                    &format!(
                        "SELECT id, value_16 FROM publication ORDER BY id LIMIT 512 OFFSET {offset}"
                    ),
                );
                let SqlResult::Rows { rows, .. } = &response.results[0] else {
                    panic!("expected publication rows");
                };
                actual.extend(rows.iter().cloned());
                if rows.len() < 512 {
                    break;
                }
            }
            let expected = if committed {
                (0..COUNT)
                    .map(|id| {
                        vec![
                            RelationalValue::Integer(id),
                            RelationalValue::Float((id + 16) as f64 + 0.25),
                        ]
                    })
                    .collect::<Vec<_>>()
            } else {
                vec![vec![
                    RelationalValue::Integer(-1),
                    RelationalValue::Float(0.0),
                ]]
            };
            assert_eq!(actual, expected, "{boundary}");
        }
    }
}

// Qualify the actual source/claim-fenced publication path separately from the
// existing large numeric publication budget fixture above.
#[cfg(unix)]
#[test]
fn ml_fenced_publication_recovers_result_revision_receipt_and_claim_atomically() {
    const TEST: &str =
        "ml_fenced_publication_recovers_result_revision_receipt_and_claim_atomically";
    fn context() -> audit::AuditContext {
        let mut audit = audit::AuditContext::embedded();
        audit.transport = "chironql-ml".into();
        audit.request_id = Some("forecast-job".into());
        audit
    }
    fn statement(sql: &str, parameters: Vec<RelationalValue>) -> SqlStatementRequest {
        SqlStatementRequest {
            sql: sql.into(),
            parameters,
        }
    }
    fn request(statements: Vec<SqlStatementRequest>) -> SqlExecutionRequest {
        SqlExecutionRequest {
            statements,
            idempotency_key: None,
            retry_id: Some("forecast-job".into()),
        }
    }
    fn schedule(current: chirondb_core::MlSourceRevision, published: bool) -> String {
        let revision = if published {
            current
        } else {
            chirondb_core::MlSourceRevision {
                data_revision: 2,
                schema_revision: 1,
                ..current
            }
        };
        json!({"epoch":"forecast-epoch", "claim": if published { None } else { Some("forecast-claim") },
            "job": if published { None } else { Some("forecast-job") }, "desired": current,
            "published": revision, "version": if published {2} else {1}}).to_string()
    }
    fn publication(source: &chirondb_core::MlSourceMetadata) -> SqlExecutionRequest {
        request(vec![
            statement("DELETE FROM forecast", vec![]),
            statement("INSERT INTO forecast VALUES (1, 11, 2), (2, 22, 2)", vec![]),
            statement(
                "UPDATE __chiron_ml_views SET version = 2, published_data = $1, published_schema = $2 WHERE name = 'forecast'",
                vec![
                    RelationalValue::Integer(source.revision.data_revision as i64),
                    RelationalValue::Integer(source.revision.schema_revision as i64),
                ],
            ),
            statement(
                "UPDATE __chiron_ml_jobs SET status = 'succeeded' WHERE id = 'forecast-job'",
                vec![],
            ),
            statement(
                "UPDATE __chiron_ml_schedule SET state = $1 WHERE name = 'forecast'",
                vec![RelationalValue::Text(schedule(source.revision, true))],
            ),
        ])
    }
    if child_mode(TEST) {
        let db = Db::open(required_path("CHIRON_ML_FENCED_DATA")).unwrap();
        let source = db.ml_source_revision("source").unwrap().unwrap();
        let fence = chirondb_core::MlPublicationFence {
            schedule_name: "forecast".into(),
            schedule_state: schedule(source.revision, false),
        };
        db.execute_ml_publication(publication(&source), &context(), &source, Some(&fence))
            .unwrap();
        // The caller has not delivered an acknowledgement yet. A crash here
        // must be reconciled by the durable receipt, never a second generation.
        chirondb_core::failpoint::check("ml_publication.before_client_ack").unwrap();
        panic!("fenced publication must stop at its injected boundary");
    }
    for (boundary, committed) in [
        ("transaction.before_prepare", false),
        ("transaction.after_prepare", false),
        ("transaction.before_commit", false),
        ("transaction.after_commit", true),
        ("ml_publication.before_client_ack", true),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let expected_source;
        {
            let db = Db::open(directory.path()).unwrap();
            restore_sql(
                &db,
                "CREATE TABLE source (id INTEGER PRIMARY KEY, value INTEGER)",
            );
            restore_sql(&db, "INSERT INTO source VALUES (1, 10), (2, 20)");
            db.execute_sql_with_audit(request(vec![
                statement("CREATE TABLE forecast (id INTEGER PRIMARY KEY, prediction INTEGER, refresh_version BIGINT)", vec![]),
                statement("INSERT INTO forecast VALUES (0, 0, 1)", vec![]),
                statement("CREATE TABLE __chiron_ml_views (name TEXT PRIMARY KEY, version BIGINT, published_data BIGINT, published_schema BIGINT)", vec![]),
                statement("INSERT INTO __chiron_ml_views VALUES ('forecast', 1, 2, 1)", vec![]),
                statement("CREATE TABLE __chiron_ml_jobs (id TEXT PRIMARY KEY, status TEXT)", vec![]),
                statement("INSERT INTO __chiron_ml_jobs VALUES ('forecast-job', 'running')", vec![]),
                statement("CREATE TABLE __chiron_ml_schedule (name TEXT PRIMARY KEY, state TEXT NOT NULL)", vec![]),
            ]), &context()).unwrap();
            restore_sql(&db, "UPDATE source SET value = 11 WHERE id = 1");
            expected_source = db.ml_source_revision("source").unwrap().unwrap();
            db.execute_sql_with_audit(
                request(vec![statement(
                    "INSERT INTO __chiron_ml_schedule VALUES ('forecast', $1)",
                    vec![RelationalValue::Text(schedule(
                        expected_source.revision,
                        false,
                    ))],
                )]),
                &context(),
            )
            .unwrap();
            db.ensure_ml_source_format().unwrap();
        }
        assert_crashed(run_child(
            TEST,
            TEST,
            boundary,
            &[("CHIRON_ML_FENCED_DATA", directory.path())],
        ));
        for restart in 0..2 {
            eprintln!("fenced ML recovery {boundary}, restart {restart}");
            let db = Db::open(directory.path()).unwrap();
            assert_eq!(
                db.ml_source_revision("source").unwrap().unwrap(),
                expected_source
            );
            let result = db.execute_sql(request(vec![
                statement("SELECT id, prediction, refresh_version FROM forecast ORDER BY id", vec![]),
                statement("SELECT version, published_data, published_schema FROM __chiron_ml_views WHERE name = 'forecast'", vec![]),
                statement("SELECT status FROM __chiron_ml_jobs WHERE id = 'forecast-job'", vec![]),
                statement("SELECT state FROM __chiron_ml_schedule WHERE name = 'forecast'", vec![]),
            ])).unwrap();
            let rows = |index: usize| match &result.results[index] {
                SqlResult::Rows { rows, .. } => rows.clone(),
                _ => panic!("expected rows"),
            };
            let generation = if committed { 2 } else { 1 };
            assert_eq!(
                rows(0),
                if committed {
                    vec![
                        vec![
                            RelationalValue::Integer(1),
                            RelationalValue::Integer(11),
                            RelationalValue::Integer(2),
                        ],
                        vec![
                            RelationalValue::Integer(2),
                            RelationalValue::Integer(22),
                            RelationalValue::Integer(2),
                        ],
                    ]
                } else {
                    vec![vec![
                        RelationalValue::Integer(0),
                        RelationalValue::Integer(0),
                        RelationalValue::Integer(1),
                    ]]
                },
                "{boundary}"
            );
            assert_eq!(
                rows(1),
                vec![vec![
                    RelationalValue::Integer(generation),
                    RelationalValue::Integer(if committed {
                        expected_source.revision.data_revision as i64
                    } else {
                        2
                    }),
                    RelationalValue::Integer(1)
                ]]
            );
            assert_eq!(
                rows(2),
                vec![vec![RelationalValue::Text(
                    if committed { "succeeded" } else { "running" }.into()
                )]]
            );
            assert_eq!(
                rows(3),
                vec![vec![RelationalValue::Text(schedule(
                    expected_source.revision,
                    committed
                ))]]
            );
            if committed {
                let stale = chirondb_core::MlPublicationFence {
                    schedule_name: "forecast".into(),
                    schedule_state: schedule(expected_source.revision, false),
                };
                assert!(
                    db.execute_ml_publication(
                        publication(&expected_source),
                        &context(),
                        &expected_source,
                        Some(&stale)
                    )
                    .is_err()
                );
                let version = restore_sql(
                    &db,
                    "SELECT version FROM __chiron_ml_views WHERE name = 'forecast'",
                );
                assert!(
                    matches!(&version.results[0], SqlResult::Rows {rows, ..} if rows == &vec![vec![RelationalValue::Integer(2)]])
                );
            }
        }
    }
}

/// Restart checkpoints (audit v2, legacy journal frontier and catalog
/// incarnations) keep every acknowledged write, the audit chain and catalog
/// retirement across clean restarts, SIGKILL after acknowledgement, SIGKILL
/// during checkpoint publication, and refuse a changed audit prefix.
#[cfg(unix)]
#[test]
fn restart_checkpoints_survive_clean_and_sigkill_restarts_and_refuse_changed_audit() {
    const TEST: &str =
        "restart_checkpoints_survive_clean_and_sigkill_restarts_and_refuse_changed_audit";
    let deadline = || Instant::now() + Duration::from_secs(30);
    if child_mode("restart-acked") {
        let db = Db::open(required_path("CHIRONDB_DATA_DIR")).unwrap();
        let _ = db.upsert("docs", vec![point("acked-after-checkpoint")]);
        return;
    }
    if child_mode("restart-shutdown") {
        let db = Db::open(required_path("CHIRONDB_DATA_DIR")).unwrap();
        db.upsert("docs", vec![point("before-interrupted-shutdown")])
            .unwrap();
        let _ = db.shutdown(deadline());
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    storage_layout::initialize_empty(&data).unwrap();
    {
        let db = Db::open(&data).unwrap();
        db.create_collection(collection_config()).unwrap();
        let mut gone = collection_config();
        gone.name = "gone".into();
        db.create_collection(gone.clone()).unwrap();
        db.upsert("gone", vec![point("retired")]).unwrap();
        // Past the 512-decision floor for a legacy journal checkpoint.
        for index in 0..520 {
            db.upsert("docs", vec![point(&format!("p{index}"))])
                .unwrap();
        }
        db.delete_collection("gone").unwrap();
        let report = db.shutdown(deadline());
        assert!(
            report.audit_flushed && !report.fallback_required,
            "{report:?}"
        );
    }
    for cache in [
        "audit/.chiron-decision-checkpoint/CURRENT",
        "transactions/journal/.chiron-decision-checkpoint/CURRENT",
    ] {
        assert!(data.join(cache).exists(), "missing {cache}");
    }

    // Clean restart from the checkpoints, then recreate the retired name
    // after the cached incarnation frontier.
    {
        let db = Db::open(&data).unwrap();
        assert_eq!(db.count("docs", None).unwrap().count, 520);
        assert!(db.count("gone", None).is_err());
        let mut gone = collection_config();
        gone.name = "gone".into();
        db.create_collection(gone).unwrap();
        db.upsert("gone", vec![point("reborn")]).unwrap();
        assert!(db.shutdown(deadline()).audit_flushed);
    }
    audit::verify_hash_chain(&data).unwrap();

    // Acknowledged write, then SIGKILL with no shutdown checkpoint.
    let marker = temp.path().join("acked.marker");
    assert_sigkilled(run_sigkill_child(
        TEST,
        "restart-acked",
        "db.after_upsert_durable",
        &marker,
        &[("CHIRONDB_DATA_DIR", &data)],
        &[],
    ));
    // SIGKILL inside each checkpoint publication.
    for boundary in [
        "transaction_checkpoint.before_link",
        "audit_checkpoint.before_publish",
        "audit_checkpoint.after_publish",
    ] {
        let marker = temp.path().join(format!("{boundary}.marker"));
        assert_sigkilled(run_sigkill_child(
            TEST,
            "restart-shutdown",
            boundary,
            &marker,
            &[("CHIRONDB_DATA_DIR", &data)],
            &[],
        ));
        audit::verify_hash_chain(&data).unwrap();
        let db = Db::open(&data).unwrap();
        let ids = [
            "p0".to_string(),
            "p519".to_string(),
            "acked-after-checkpoint".to_string(),
        ];
        assert_eq!(db.get_points("docs", &ids).unwrap().len(), 3, "{boundary}");
        assert_eq!(
            db.get_points("gone", &["reborn".to_string()])
                .unwrap()
                .len(),
            1,
            "{boundary}"
        );
        drop(db);
    }
    {
        let db = Db::open(&data).unwrap();
        db.upsert("docs", vec![point("after-crashes")]).unwrap();
        assert!(db.shutdown(deadline()).audit_flushed);
    }
    audit::verify_hash_chain(&data).unwrap();

    // A changed byte before the cached boundary is never trusted: the open
    // falls back to full verification, which refuses the broken chain.
    let log = data.join("audit/audit.jsonl");
    let mut bytes = fs::read(&log).unwrap();
    let offset = bytes
        .windows(b"embedded-system".len())
        .position(|value| value == b"embedded-system")
        .unwrap();
    bytes[offset] = b'X';
    fs::write(&log, &bytes).unwrap();
    assert!(Db::open(&data).is_err());
}

fn child_mode(expected: &str) -> bool {
    std::env::var(CHILD_MODE).is_ok_and(|mode| mode == expected)
}

fn required_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("missing {name}")))
}

fn run_child(test: &str, mode: &str, boundary: &str, paths: &[(&str, &Path)]) -> Output {
    run_child_with_action(test, mode, "exit", boundary, paths)
}

fn run_error_child(test: &str, mode: &str, boundary: &str, paths: &[(&str, &Path)]) -> Output {
    run_child_with_action(test, mode, "error", boundary, paths)
}

fn run_child_with_action(
    test: &str,
    mode: &str,
    action: &str,
    boundary: &str,
    paths: &[(&str, &Path)],
) -> Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg("--exact")
        .arg(test)
        .arg("--nocapture")
        .env(CHILD_MODE, mode)
        .env("CHIRONDB_FAILPOINT", format!("{action}:{boundary}"));
    for (name, path) in paths {
        command.env(name, path);
    }
    command.output().unwrap()
}

#[cfg(unix)]
fn run_sigkill_child(
    test: &str,
    mode: &str,
    boundary: &str,
    marker: &Path,
    paths: &[(&str, &Path)],
    values: &[(&str, &str)],
) -> Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg("--exact")
        .arg(test)
        .arg("--nocapture")
        .env(CHILD_MODE, mode)
        .env("CHIRONDB_FAILPOINT", format!("pause:{boundary}"))
        .env("CHIRONDB_FAILPOINT_MARKER", marker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, path) in paths {
        command.env(name, path);
    }
    for (name, value) in values {
        command.env(name, value);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !marker.exists() && Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("child exited before failpoint marker: {status}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(marker.exists(), "child did not reach {boundary} within 30s");
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    // SAFETY: the PID belongs to the child spawned immediately above and
    // signal 9 has the same value on every required Unix test platform.
    assert_eq!(unsafe { kill(child.id() as i32, 9) }, 0);
    child.wait_with_output().unwrap()
}

fn assert_crashed(output: Output) {
    assert_eq!(
        output.status.code(),
        Some(86),
        "child did not crash at failpoint; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_succeeded(output: Output) {
    assert!(
        output.status.success(),
        "child failed ({}) ; stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
fn assert_sigkilled(output: Output) {
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(
        output.status.signal(),
        Some(9),
        "child was not killed by SIGKILL; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn prepare_database(data_dir: &Path, point_id: &str) {
    storage_layout::initialize_empty(data_dir).unwrap();
    let db = Db::open(data_dir).unwrap();
    db.create_collection(collection_config()).unwrap();
    db.upsert(
        "docs",
        vec![Point {
            id: point_id.to_string(),
            vector: vec![1.0, 2.0],
            vectors: HashMap::new(),
            sparse_vector: None,
            payload: json!({"source": point_id}),
        }],
    )
    .unwrap();
    db.compact_collection("docs").unwrap();
}

fn point(id: &str) -> Point {
    Point {
        id: id.to_string(),
        vector: vec![1.0, 2.0],
        vectors: HashMap::new(),
        sparse_vector: None,
        payload: json!({"source": id}),
    }
}

fn collection_config() -> CollectionConfig {
    CollectionConfig {
        name: "docs".to_string(),
        vector_dim: 2,
        metric: DistanceMetric::L2,
        shards: 1,
        replicas: 1,
        quantization: None,
        payload_schema: Default::default(),
        named_vector_dims: Default::default(),
        hnsw_m: None,
        hnsw_ef_construction: None,
        hnsw_ef_search: None,
        recall_sla: None,
        max_vector_norm: None,
        max_sparse_nnz: None,
        max_sparse_weight: None,
        index_kind: None,
        streamer_max_bytes: 0,
        text_analyzer: Default::default(),
    }
}

fn write_keyring(path: &Path, active_key_id: &str) {
    fs::write(
        path,
        json!({
            "version": 1,
            "active_key_id": active_key_id,
            "keys": [
                {"id": "key-old1", "key_base64": STANDARD.encode([41_u8; 32])},
                {"id": "key-new1", "key_base64": STANDARD.encode([42_u8; 32])},
            ],
        })
        .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}
