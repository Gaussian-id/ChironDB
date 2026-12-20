//! Request ids on HTTP and gRPC responses, in the audit log and in log lines.
use std::path::Path;

use chirondb::{
    Db, api,
    auth::AuthConfig,
    grpc::{self, chiron_pb::chiron_db_client::ChironDbClient, pb},
};
use serde_json::Value;
use tokio::net::TcpListener;

const KEY: &str = "request-tracing-test-key";

fn audit_request_ids(root: &Path, operation: &str) -> Vec<Value> {
    std::fs::read_to_string(root.join("audit/audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["operation"] == operation)
        .map(|event| event["request_id"].clone())
        .collect()
}

async fn serve_http(db: Db, auth: AuthConfig) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = api::router_with_auth(db, auth);
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{address}"), server)
}

fn response_id(response: &reqwest::Response) -> String {
    response
        .headers()
        .get("x-request-id")
        .expect("x-request-id response header")
        .to_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn generated_request_id_is_returned_and_audited() {
    let root = tempfile::tempdir().unwrap();
    let db = Db::open(root.path()).unwrap();
    let (base, server) = serve_http(db, AuthConfig::from_optional_key(Some(KEY.to_string()))).await;
    let client = reqwest::Client::new();
    let response = client
        .get(format!("{base}/v1/collections"))
        .bearer_auth(KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let id = response_id(&response);
    assert!(uuid::Uuid::parse_str(&id).is_ok(), "generated id: {id}");
    assert_eq!(
        audit_request_ids(root.path(), "http_authenticate"),
        [Value::String(id)]
    );
    // Errors carry an id too, even when no handler ran.
    let denied = client
        .get(format!("{base}/collections"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), reqwest::StatusCode::UNAUTHORIZED);
    response_id(&denied);
    let health = client.get(format!("{base}/health")).send().await.unwrap();
    response_id(&health);
    server.abort();
}

#[tokio::test]
async fn client_request_id_is_echoed() {
    let root = tempfile::tempdir().unwrap();
    let db = Db::open(root.path()).unwrap();
    let auth = AuthConfig::from_optional_key(Some(KEY.to_string())).with_rate_limit(Some(1));
    let (base, server) = serve_http(db, auth).await;
    let client = reqwest::Client::new();
    let mut statuses = Vec::new();
    for attempt in 0..5 {
        let id = format!("client-{attempt}:trace/ABC_~");
        let response = client
            .get(format!("{base}/collections"))
            .bearer_auth(KEY)
            .header("x-request-id", &id)
            .send()
            .await
            .unwrap();
        assert_eq!(response_id(&response), id);
        statuses.push(response.status());
    }
    assert!(
        statuses.contains(&reqwest::StatusCode::TOO_MANY_REQUESTS),
        "rate limit of 1/s must reject one of five requests: {statuses:?}"
    );
    let limited = audit_request_ids(root.path(), "http_rate_limit");
    assert!(!limited.is_empty());
    for id in limited {
        assert!(id.as_str().unwrap().starts_with("client-"), "{id}");
    }
    server.abort();
}

#[tokio::test]
async fn invalid_client_request_id_is_replaced() {
    let root = tempfile::tempdir().unwrap();
    let db = Db::open(root.path()).unwrap();
    let (base, server) = serve_http(db, AuthConfig::from_optional_key(Some(KEY.to_string()))).await;
    let client = reqwest::Client::new();
    let too_long = "a".repeat(129);
    for invalid in [too_long.as_str(), "has space", ""] {
        let response = client
            .get(format!("{base}/collections"))
            .bearer_auth(KEY)
            .header("x-request-id", invalid)
            .send()
            .await
            .unwrap();
        let id = response_id(&response);
        assert_ne!(id, invalid);
        assert!(uuid::Uuid::parse_str(&id).is_ok(), "replacement id: {id}");
    }
    let longest = "b".repeat(128);
    let response = client
        .get(format!("{base}/collections"))
        .bearer_auth(KEY)
        .header("x-request-id", &longest)
        .send()
        .await
        .unwrap();
    assert_eq!(response_id(&response), longest);
    let audited = audit_request_ids(root.path(), "http_authenticate");
    assert_eq!(audited.len(), 4);
    assert!(
        audited
            .iter()
            .all(|id| id.as_str().is_some_and(|id| id.len() <= 128))
    );
    server.abort();
}

#[tokio::test]
async fn grpc_request_id_is_echoed_generated_and_audited() {
    let root = tempfile::tempdir().unwrap();
    let db = Db::open(root.path()).unwrap();
    let addr = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap()
    };
    let auth = AuthConfig::from_optional_key(Some(KEY.to_string()));
    let served = db.clone();
    let server =
        tokio::spawn(async move { grpc::serve_with_auth(served, auth, addr).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let mut client = ChironDbClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let mut request = tonic::Request::new(pb::ListCollectionsRequest {});
    let metadata = request.metadata_mut();
    metadata.insert("authorization", format!("Bearer {KEY}").parse().unwrap());
    metadata.insert("x-request-id", "grpc-client-id".parse().unwrap());
    let response = client.list_collections(request).await.unwrap();
    assert_eq!(
        response.metadata().get("x-request-id").unwrap(),
        "grpc-client-id"
    );
    assert_eq!(
        audit_request_ids(root.path(), "grpc_authenticate"),
        [Value::String("grpc-client-id".to_string())]
    );

    let denied = client
        .list_collections(tonic::Request::new(pb::ListCollectionsRequest {}))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::Unauthenticated);
    let generated = denied
        .metadata()
        .get("x-request-id")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(uuid::Uuid::parse_str(generated).is_ok(), "{generated}");

    server.abort();
}
