//! The JSON log format, end to end: an HTTP request's log lines are JSON
//! objects that carry its request id.
//!
//! Kept alone in its own test binary: a thread-local subscriber can miss
//! events when other tests hit the same callsites concurrently on other
//! threads (tracing caches callsite interest process-wide).
use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use chirondb::{
    Db, api,
    auth::AuthConfig,
    observability::{LogFormat, log_layer},
};
use serde_json::Value;
use tokio::net::TcpListener;
use tracing_subscriber::{fmt::writer::BoxMakeWriter, layer::SubscriberExt};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn json_log_format_emits_one_object_per_line() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::registry().with(log_layer(
        LogFormat::Json,
        BoxMakeWriter::new(move || writer.clone()),
        false,
    ));
    // A current-thread runtime keeps the server task on this thread, so the
    // thread-local default subscriber sees its events.
    let _default = tracing::subscriber::set_default(subscriber);
    let root = tempfile::tempdir().unwrap();
    let db = Db::open(root.path()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = api::router_with_auth(db, AuthConfig::disabled());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let response = reqwest::Client::new()
        .get(format!("{base}/health"))
        .header("x-request-id", "json-log-id")
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["x-request-id"], "json-log-id");
    server.abort();

    let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        !output.contains('\u{1b}'),
        "JSON logs must not carry ANSI codes"
    );
    let lines: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
        .collect();
    assert!(!lines.is_empty());
    assert!(
        lines.iter().any(|line| line["spans"]
            .as_array()
            .is_some_and(|spans| spans.iter().any(|span| span["request_id"] == "json-log-id"))),
        "a request log line must carry the request id: {output}"
    );
}
