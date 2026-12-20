//! Load-shed (429) audit regressions: a shed request writes one record, and a
//! retry storm must not park the runtime behind audit fsync waits.
use super::{AuthConfig, require_http_auth};
use crate::Db;
use axum::{Router, http::StatusCode, middleware, routing::post};
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::Semaphore;

/// Each admitted handler counts itself in `entered`, then waits for one gate
/// permit, so it holds its work permit until the test opens the gate.
fn router(db: &Db, auth: AuthConfig, gate: Arc<Semaphore>, entered: Arc<AtomicUsize>) -> Router {
    Router::new()
        .route(
            "/collections/{name}/search",
            post(move || {
                let (gate, entered) = (Arc::clone(&gate), Arc::clone(&entered));
                async move {
                    entered.fetch_add(1, Ordering::AcqRel);
                    drop(gate.acquire().await.unwrap());
                    StatusCode::OK
                }
            }),
        )
        .route_layer(middleware::from_fn_with_state(
            (auth, db.clone()),
            require_http_auth,
        ))
}

async fn serve(router: Router) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    address
}

fn records(directory: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(directory.join("audit/audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn for_request<'a>(records: &'a [Value], request_id: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|record| record["request_id"] == request_id)
        .collect()
}

/// The shed record identifies the caller exactly as the authentication record
/// of an admitted request does.
fn assert_shed_record(shed: &Value, admitted: &Value, operation: &str) {
    assert_eq!(shed["category"], "resource");
    assert_eq!(shed["operation"], operation);
    assert_eq!(shed["outcome"], "denied");
    assert_eq!(shed["error_code"], "resource_exhausted");
    for field in ["principal_id", "tenant_id", "collection", "transport"] {
        assert_eq!(shed[field], admitted[field], "{field}");
    }
    assert_eq!(shed["collection"], "docs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shed_request_writes_single_audit_record() {
    let client = reqwest::Client::new();

    // Work limit: one slot and an eight-deep queue, so of ten concurrent
    // requests exactly one is shed while the gate is closed.
    let directory = tempfile::tempdir().unwrap();
    let db = Db::open(directory.path()).unwrap();
    let gate = Arc::new(Semaphore::new(0));
    let auth = AuthConfig::disabled().with_work_limits(1, 1);
    let address = serve(router(&db, auth, Arc::clone(&gate), Arc::default())).await;
    let mut requests = tokio::task::JoinSet::new();
    for index in 0..10 {
        let request = client
            .post(format!("http://{address}/collections/docs/search"))
            .header("x-request-id", format!("work-{index}"))
            .send();
        requests.spawn(async move { (index, request.await.unwrap().status()) });
    }
    let first = tokio::time::timeout(std::time::Duration::from_secs(10), requests.join_next())
        .await
        .expect("the shed request must answer while the others are held")
        .unwrap()
        .unwrap();
    assert_eq!(first.1, StatusCode::TOO_MANY_REQUESTS);
    gate.add_permits(1);
    let mut admitted = Vec::new();
    while let Some(result) = requests.join_next().await {
        let (index, status) = result.unwrap();
        assert_eq!(status, StatusCode::OK, "work-{index}");
        admitted.push(index);
    }
    assert_eq!(admitted.len(), 9);
    let rows = records(directory.path());
    let shed = for_request(&rows, &format!("work-{}", first.0));
    assert_eq!(shed.len(), 1, "a shed request writes one record: {shed:?}");
    let admitted = for_request(&rows, &format!("work-{}", admitted[0]));
    assert_eq!(admitted.len(), 2, "{admitted:?}");
    assert_eq!(admitted[0]["operation"], "http_authenticate");
    assert_eq!(admitted[1]["operation"], "http_read");
    assert_shed_record(shed[0], admitted[0], "http_work_limit");
    crate::audit::verify_hash_chain(directory.path()).unwrap();

    // Rate limit: one request per second, so the second request is shed.
    let directory = tempfile::tempdir().unwrap();
    let db = Db::open(directory.path()).unwrap();
    let auth = AuthConfig::disabled().with_rate_limit(Some(1));
    let gate = Arc::new(Semaphore::new(1));
    let address = serve(router(&db, auth, gate, Arc::default())).await;
    let mut statuses = Vec::new();
    for index in 0..2 {
        let response = client
            .post(format!("http://{address}/collections/docs/search"))
            .header("x-request-id", format!("rate-{index}"))
            .send()
            .await
            .unwrap();
        statuses.push(response.status());
    }
    assert_eq!(statuses, [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);
    let rows = records(directory.path());
    let shed = for_request(&rows, "rate-1");
    assert_eq!(shed.len(), 1, "a shed request writes one record: {shed:?}");
    assert_shed_record(shed[0], for_request(&rows, "rate-0")[0], "http_rate_limit");
    crate::audit::verify_hash_chain(directory.path()).unwrap();
}

/// Calls the router in process: with a paused clock, time then advances only
/// while every request waits on a timer, so the shed delay cannot elapse
/// while admitted requests are still running.
fn call(router: &Router, key: Option<&str>) -> tokio::task::JoinHandle<StatusCode> {
    use tonic::codegen::Service;
    let mut request = axum::http::Request::post("/collections/docs/search");
    if let Some(key) = key {
        request = request.header("x-chirondb-api-key", key);
    }
    let request = request.body(axum::body::Body::empty()).unwrap();
    let mut router = router.clone();
    tokio::spawn(async move { router.call(request).await.unwrap().status() })
}

async fn settle() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

/// A shed request is answered only after `SHED_RESPONSE_DELAY` and holds no
/// work slot or queue position meanwhile: requests admitted during the delay
/// are served before the shed response leaves.
#[tokio::test(start_paused = true)]
async fn shed_response_is_delayed_without_holding_a_work_slot() {
    use crate::dispatch::SHED_RESPONSE_DELAY;
    use tokio::time::Instant;
    let directory = tempfile::tempdir().unwrap();
    let db = Db::open(directory.path()).unwrap();
    let gate = Arc::new(Semaphore::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    // One slot and an eight-deep queue: the tenth request is shed.
    let auth = AuthConfig::disabled().with_work_limits(1, 1);
    let router = router(&db, auth, Arc::clone(&gate), Arc::clone(&entered));
    let admitted = (0..9).map(|_| call(&router, None)).collect::<Vec<_>>();
    settle().await;
    assert_eq!(entered.load(Ordering::Acquire), 1);
    let started = Instant::now();
    let shed = call(&router, None);
    settle().await;
    assert!(!shed.is_finished(), "the shed response was not delayed");
    // The slot and the queue drain, and one more request is admitted and
    // served, all while the shed response is still waiting.
    gate.add_permits(1);
    for request in admitted {
        assert_eq!(request.await.unwrap(), StatusCode::OK);
    }
    assert_eq!(call(&router, None).await.unwrap(), StatusCode::OK);
    assert!(started.elapsed() < SHED_RESPONSE_DELAY);
    assert!(
        !shed.is_finished(),
        "admitted requests waited for the delay"
    );
    assert_eq!(shed.await.unwrap(), StatusCode::TOO_MANY_REQUESTS);
    assert!(started.elapsed() >= SHED_RESPONSE_DELAY);
    let shed = records(directory.path())
        .into_iter()
        .filter(|record| record["operation"] == "http_work_limit")
        .count();
    assert_eq!(shed, 1);
}

/// Authentication and authorization failures are not load shedding and are
/// answered without the shed delay.
#[tokio::test(start_paused = true)]
async fn auth_failures_are_not_delayed() {
    use crate::dispatch::SHED_RESPONSE_DELAY;
    use crate::rbac::{ApiKeyEntry, RbacConfig, Role};
    use tokio::time::Instant;
    let directory = tempfile::tempdir().unwrap();
    let db = Db::open(directory.path()).unwrap();
    let auth =
        AuthConfig::from_optional_key(Some("scoped-key".to_string())).with_rbac(RbacConfig {
            keys: vec![ApiKeyEntry {
                id: Some("scoped".to_string()),
                key: "scoped-key".to_string(),
                tenant_id: None,
                role: Role::Admin,
                allowed_collections: vec!["other".to_string()],
                max_collections: None,
                capabilities: Vec::new(),
            }],
        });
    let router = router(&db, auth, Arc::new(Semaphore::new(1)), Arc::default());
    for (key, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some("scoped-key"), StatusCode::FORBIDDEN),
    ] {
        let started = Instant::now();
        assert_eq!(call(&router, key).await.unwrap(), expected);
        assert!(
            started.elapsed() < SHED_RESPONSE_DELAY,
            "{expected} was delayed"
        );
    }
}

/// A retry storm of shed requests on a two-worker runtime, with the audit
/// group fsync stalled: the shed requests must answer at once and the one
/// admitted request must still complete. Before the fix every shed request
/// blocked a worker on the stalled fsync, so the admitted one never ran.
#[cfg(feature = "fault-injection")]
#[test]
fn shed_storm_does_not_starve_admitted_request() {
    use std::time::{Duration, Instant};
    const TEST: &str = "auth::shed_tests::shed_storm_does_not_starve_admitted_request";
    const CHILD: &str = "CHIRON_SHED_STORM_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let scratch = tempfile::tempdir().unwrap();
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, scratch.path())
                .env("CHIRONDB_FAILPOINT", "pause:audit.before_group_sync")
                .env("CHIRONDB_FAILPOINT_MARKER", scratch.path().join("marker"))
                .env("CHIRONDB_FAILPOINT_RELEASE", scratch.path().join("release"))
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    let shared = std::path::PathBuf::from(std::env::var_os(CHILD).unwrap());
    let (marker, release) = (shared.join("marker"), shared.join("release"));
    let directory = tempfile::tempdir().unwrap();
    let db = Db::open(directory.path()).unwrap();
    assert_eq!(db.audit_read_ack(), crate::audit::ReadAck::Grouped);
    // Stall the group fsync: from here any record that waits for durability
    // blocks until release.
    db.audit_access_event(
        "access", "warmup", "success", None, "warmup", None, "http", None, None,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(marker.exists(), "group committer did not reach the pause");
    // Safety net: a regression parks both workers until the fsync resumes.
    let fallback_release = release.clone();
    let fallback = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(8));
        let _ = std::fs::write(fallback_release, b"continue");
    });

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let gate = Arc::new(Semaphore::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    let auth = AuthConfig::disabled().with_work_limits(1, 1);
    let router = router(&db, auth, Arc::clone(&gate), Arc::clone(&entered));
    let address = runtime.block_on(serve(router));
    let client = reqwest::blocking::Client::new();
    let url = format!("http://{address}/collections/docs/search");
    let send = {
        let (client, url) = (client.clone(), url.clone());
        move || client.post(url).send().unwrap().status()
    };

    let admitted = std::thread::spawn(send.clone());
    let deadline = Instant::now() + Duration::from_secs(10);
    while entered.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        entered.load(Ordering::Acquire),
        1,
        "no request was admitted"
    );

    // 50 more requests: eight queue behind the admitted one, 42 are shed.
    let (sender, statuses) = std::sync::mpsc::channel();
    for _ in 0..50 {
        let (send, sender) = (send.clone(), sender.clone());
        std::thread::spawn(move || sender.send((send(), Instant::now())).unwrap());
    }
    let storm = Instant::now();
    let mut shed = 0;
    while shed < 42 {
        let Ok((status, _)) = statuses.recv_timeout(Duration::from_secs(4)) else {
            break;
        };
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        shed += 1;
    }
    let shed_elapsed = storm.elapsed();

    let opened = Instant::now();
    gate.add_permits(1);
    let admitted = admitted.join().unwrap();
    let admitted_elapsed = opened.elapsed();
    let queued = (0..8)
        .map(|_| statuses.recv_timeout(Duration::from_secs(10)).unwrap().0)
        .collect::<Vec<_>>();
    std::fs::write(&release, b"continue").unwrap();
    fallback.join().unwrap();
    runtime.shutdown_background();

    assert_eq!(shed, 42, "shed requests did not answer within the bound");
    assert!(
        shed_elapsed < Duration::from_secs(2),
        "shed responses took {shed_elapsed:?}"
    );
    assert_eq!(admitted, StatusCode::OK);
    assert!(
        admitted_elapsed < Duration::from_secs(2),
        "admitted request stalled for {admitted_elapsed:?} behind shed audit waits"
    );
    assert!(queued.iter().all(|status| *status == StatusCode::OK));
}
