use super::*;
use std::time::Duration;

#[tokio::test]
async fn queued_native_work_preserves_principal_limit_and_grants_after_release() {
    let auth = AuthConfig::disabled().with_work_limits(2, 1);
    let principal = Permission::unrestricted_for("reader");
    let other = Permission::unrestricted_for("other");
    let held = auth.try_begin_work(&principal).unwrap();
    let cancelled = AtomicBool::new(false);
    let queued = acquire_legacy_pg_work(&auth, &principal, &cancelled);
    tokio::pin!(queued);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut queued)
            .await
            .is_err()
    );
    // Strict admission must not borrow the idle second principal's capacity.
    let other_held = auth.try_begin_work(&other).unwrap();
    drop(held);
    let granted = tokio::time::timeout(Duration::from_secs(1), &mut queued)
        .await
        .unwrap()
        .unwrap();
    assert!(auth.try_begin_work(&principal).is_none());
    drop(granted);
    drop(other_held);
    assert!(auth.try_begin_work(&principal).is_some());
}

#[tokio::test]
async fn cancelled_native_queue_releases_registration_without_taking_capacity() {
    let auth = AuthConfig::disabled().with_work_limits(1, 1);
    let principal = Permission::unrestricted_for("reader");
    let held = auth.try_begin_work(&principal).unwrap();
    let cancelled = AtomicBool::new(false);
    let queued = acquire_legacy_pg_work(&auth, &principal, &cancelled);
    tokio::pin!(queued);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut queued)
            .await
            .is_err()
    );
    cancelled.store(true, Ordering::Release);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut queued)
            .await
            .unwrap()
            .is_none()
    );
    drop(held);
    assert!(auth.try_begin_work(&principal).is_some());
    assert!(
        acquire_legacy_pg_work(&auth, &principal, &cancelled)
            .await
            .is_none()
    );
    assert!(auth.try_begin_work(&principal).is_some());
}

#[tokio::test]
async fn queued_cancellation_and_overload_keep_durable_audit_events() {
    let directory = tempfile::tempdir().unwrap();
    let db = Db::open(directory.path()).unwrap();
    let principal = Permission::unrestricted_for("reader");
    let mut bytes = Vec::new();
    write_legacy_work_error(&db, &principal, &mut bytes, true)
        .await
        .unwrap();
    write_legacy_work_error(&db, &principal, &mut bytes, false)
        .await
        .unwrap();
    let wire = String::from_utf8(bytes).unwrap();
    assert!(wire.contains("57014") && wire.contains("53300"));
    let text = std::fs::read_to_string(directory.path().join("audit/audit.jsonl")).unwrap();
    let records = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["operation"], "pgwire_work_cancel");
    assert_eq!(records[0]["outcome"], "cancelled");
    assert_eq!(records[1]["operation"], "pgwire_work_limit");
    assert_eq!(records[1]["outcome"], "denied");
    assert!(
        records
            .iter()
            .all(|r| r["transport"] == "pgwire" && r["principal_id"] == "reader")
    );
    crate::audit::verify_hash_chain(directory.path()).unwrap();
}
