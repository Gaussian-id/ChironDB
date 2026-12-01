//! Canonical read audit publication and permission regressions.
use serde_json::Value;
use tonic::Code;

#[test]
fn pipelined_search_requires_authentication_and_preserves_collection_denials() {
    let directory = tempfile::tempdir().unwrap();
    let db = crate::Db::open(directory.path()).unwrap();
    let entry: crate::rbac::ApiKeyEntry = serde_json::from_value(serde_json::json!({
        "key":"unused-test-credential", "id":"reader", "role":"read_only",
        "allowed_collections":["allowed"]
    }))
    .unwrap();
    let principal = crate::rbac::Permission::from_entry(&entry);
    let context = crate::audit::AuditContext {
        principal_id: principal.id.clone(),
        tenant_id: None,
        transport: "grpc".into(),
        request_id: None,
    };
    let audit = crate::grpc_audit::SearchAudit::default();
    assert_eq!(
        super::authorize_vector_search_grpc(&db, &principal, "allowed", Some(&audit))
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    audit.authenticate(&db, &context).unwrap();
    assert_eq!(
        super::authorize_vector_search_grpc(&db, &principal, "blocked", Some(&audit))
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    audit.finish().unwrap();
    let rows = std::fs::read_to_string(directory.path().join("audit/audit.jsonl")).unwrap();
    let rows: Vec<Value> = rows
        .lines()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["operation"], "grpc_authenticate");
    assert_eq!(rows[1]["outcome"], "denied");
    assert_eq!(rows[1]["collection"], "blocked");
    crate::audit::verify_hash_chain(directory.path()).unwrap();
}

#[test]
fn pipelined_search_retains_both_audit_events_and_rejects_duplicate_authorization() {
    let directory = tempfile::tempdir().unwrap();
    let db = crate::Db::open(directory.path()).unwrap();
    let principal = crate::rbac::Permission::unrestricted_for("reader");
    let context = crate::audit::AuditContext {
        principal_id: principal.id.clone(),
        tenant_id: None,
        transport: "grpc".into(),
        request_id: None,
    };
    let audit = crate::grpc_audit::SearchAudit::default();
    audit.authenticate(&db, &context).unwrap();
    super::authorize_vector_search_grpc(&db, &principal, "docs", Some(&audit)).unwrap();
    assert_eq!(
        super::authorize_vector_search_grpc(&db, &principal, "docs", Some(&audit))
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    audit.finish().unwrap();
    let rows = std::fs::read_to_string(directory.path().join("audit/audit.jsonl")).unwrap();
    let rows: Vec<Value> = rows
        .lines()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["operation"], "grpc_authenticate");
    assert_eq!(rows[1]["operation"], "grpc_request");
    assert_eq!(rows[1]["outcome"], "authorized");
    assert_eq!(rows[1]["collection"], "docs");
    crate::audit::verify_hash_chain(directory.path()).unwrap();
}

#[test]
fn grouped_read_ack_keeps_records_ordered_and_denials_audited() {
    let directory = tempfile::tempdir().unwrap();
    let db = crate::Db::open(directory.path()).unwrap();
    db.set_audit_read_ack(crate::audit::ReadAck::Grouped);
    let principal = crate::rbac::Permission::unrestricted_for("reader");
    let context = crate::audit::AuditContext {
        principal_id: principal.id.clone(),
        tenant_id: None,
        transport: "grpc".into(),
        request_id: None,
    };
    for _ in 0..3 {
        let audit = crate::grpc_audit::SearchAudit::default();
        audit.authenticate(&db, &context).unwrap();
        super::authorize_vector_search_grpc(&db, &principal, "docs", Some(&audit)).unwrap();
        audit.finish().unwrap();
    }
    let entry: crate::rbac::ApiKeyEntry = serde_json::from_value(serde_json::json!({
        "key":"unused-test-credential", "id":"limited", "role":"read_only",
        "allowed_collections":["allowed"]
    }))
    .unwrap();
    let limited = crate::rbac::Permission::from_entry(&entry);
    let audit = crate::grpc_audit::SearchAudit::default();
    audit.authenticate(&db, &context).unwrap();
    assert_eq!(
        super::authorize_vector_search_grpc(&db, &limited, "blocked", Some(&audit))
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    audit.finish().unwrap();
    drop(db);
    let rows = std::fs::read_to_string(directory.path().join("audit/audit.jsonl")).unwrap();
    let rows: Vec<Value> = rows
        .lines()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect();
    assert_eq!(rows.len(), 8);
    assert_eq!(rows[5]["outcome"], "authorized");
    assert_eq!(rows[7]["outcome"], "denied");
    assert_eq!(rows[7]["collection"], "blocked");
    crate::audit::verify_hash_chain(directory.path()).unwrap();
}

/// A durable Search acknowledgement waits for the audit fsync. That wait must
/// run off the Tokio workers: on a single-worker runtime a paused group sync
/// must not stop other tasks from making progress.
#[cfg(feature = "fault-injection")]
#[test]
fn durable_search_audit_wait_does_not_block_the_async_runtime() {
    const TEST: &str =
        "grpc::pipelined_audit_tests::durable_search_audit_wait_does_not_block_the_async_runtime";
    const CHILD: &str = "CHIRON_GRPC_AUDIT_WAIT_CHILD";
    let scratch = tempfile::tempdir().unwrap();
    let marker = scratch.path().join("marker");
    let release = scratch.path().join("release");
    if std::env::var_os(CHILD).is_none() {
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, scratch.path())
                .env("CHIRONDB_FAILPOINT", "pause:audit.before_group_sync")
                .env("CHIRONDB_FAILPOINT_MARKER", &marker)
                .env("CHIRONDB_FAILPOINT_RELEASE", &release)
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    let shared = std::path::PathBuf::from(std::env::var_os(CHILD).unwrap());
    let (marker, release) = (shared.join("marker"), shared.join("release"));
    let directory = tempfile::tempdir().unwrap();
    let db = crate::Db::open(directory.path()).unwrap();
    // A standard installation defaults to grouped; force the Track A wait.
    db.set_audit_read_ack(crate::audit::ReadAck::Durable);
    let principal = crate::rbac::Permission::unrestricted_for("reader");
    let context = crate::audit::AuditContext {
        principal_id: principal.id.clone(),
        tenant_id: None,
        transport: "grpc".into(),
        request_id: None,
    };
    let audit = crate::grpc_audit::SearchAudit::default();
    audit.authenticate(&db, &context).unwrap();
    super::authorize_vector_search_grpc(&db, &principal, "docs", Some(&audit)).unwrap();
    // Safety net: a regression would block the only worker; release the
    // paused sync after 3 s so the test fails on timing instead of hanging.
    let fallback_release = release.clone();
    let fallback = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(3));
        let _ = std::fs::write(fallback_release, b"continue");
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let finish = tokio::spawn(audit.finish_off_runtime());
        let started = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let heartbeat = started.elapsed();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !marker.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            marker.exists(),
            "group committer did not reach the paused sync"
        );
        assert!(
            heartbeat < std::time::Duration::from_secs(1),
            "runtime stalled for {heartbeat:?} behind the audit wait"
        );
        assert!(!finish.is_finished(), "acknowledged before the fsync");
        std::fs::write(&release, b"continue").unwrap();
        finish.await.unwrap().unwrap();
    });
    fallback.join().unwrap();
    crate::audit::verify_hash_chain(directory.path()).unwrap();
}
