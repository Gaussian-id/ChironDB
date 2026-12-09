use super::*;
use std::time::Duration;

#[tokio::test]
async fn native_work_borrows_idle_slots_but_leaves_the_last_one_for_others() {
    let auth = AuthConfig::disabled().with_work_limits(3, 1);
    let principal = Permission::unrestricted_for("reader");
    let other = Permission::unrestricted_for("other");
    let cancelled = AtomicBool::new(false);
    let own = auth.try_begin_work(&principal).unwrap();
    // An idle global slot beyond the principal's quota is borrowed at once,
    // as HTTP requests do...
    let borrowed = tokio::time::timeout(
        Duration::from_secs(1),
        acquire_legacy_pg_work(&auth, &principal, &cancelled),
    )
    .await
    .unwrap()
    .unwrap();
    // ...but never the last free one: it stays available to another principal.
    let queued = acquire_legacy_pg_work(&auth, &principal, &cancelled);
    tokio::pin!(queued);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut queued)
            .await
            .is_err()
    );
    let other_held = auth.try_begin_work(&other).unwrap();
    // A slot released while the principal is over quota with no reserve left
    // does not admit it; one that brings it back within quota does.
    drop(borrowed);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut queued)
            .await
            .is_err()
    );
    drop(own);
    let granted = tokio::time::timeout(Duration::from_secs(1), &mut queued)
        .await
        .unwrap()
        .unwrap();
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
