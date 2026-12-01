//! HTTP answers 503 `starting` while the database opens, then serves the real
//! router on the same listener. The `db_open.*` pause failpoints hold the
//! open at a known phase, so they need `--features fault-injection`.
#![cfg(all(unix, feature = "fault-injection"))]

use std::{
    net::{SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use reqwest::{StatusCode, blocking::Client, header::RETRY_AFTER};
use serde_json::Value;
use tempfile::TempDir;

fn unused_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn spawn(data: &Path, http: SocketAddr, failpoint: &str, temp: &Path, stderr: Stdio) -> Child {
    Command::new(env!("CARGO_BIN_EXE_chirondb"))
        .arg("--data-dir")
        .arg(data)
        .args([
            "--listen-http",
            &http.to_string(),
            "--listen-grpc",
            &unused_address().to_string(),
            "--listen-wire",
            &unused_address().to_string(),
            "--drift-monitor-interval-secs",
            "0",
        ])
        .env("CHIRONDB_FAILPOINT", failpoint)
        .env("CHIRONDB_FAILPOINT_MARKER", temp.join("paused"))
        .env("CHIRONDB_FAILPOINT_RELEASE", temp.join("release"))
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap()
}

fn get(client: &Client, http: SocketAddr, path: &str) -> (StatusCode, Option<String>, Value) {
    let response = client.get(format!("http://{http}{path}")).send().unwrap();
    let status = response.status();
    let retry = response
        .headers()
        .get(RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_string());
    (status, retry, response.json().unwrap())
}

#[test]
fn http_answers_starting_during_open_then_serves_on_the_same_listener() {
    let temp = TempDir::new().unwrap();
    let data = temp.path().join("data");
    let http = unused_address();
    let mut child = spawn(
        &data,
        http,
        "pause:db_open.collections",
        temp.path(),
        Stdio::null(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !temp.path().join("paused").exists() {
        assert!(child.try_wait().unwrap().is_none(), "server exited early");
        assert!(Instant::now() < deadline, "open never reached the pause");
        thread::sleep(Duration::from_millis(20));
    }

    // Open is held inside collection recovery: the port must already answer.
    let client = Client::new();
    for path in ["/health", "/v1/health"] {
        let (status, retry, body) = get(&client, http, path);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(retry.as_deref(), Some("1"));
        assert_eq!(body["status"], "starting");
        assert_eq!(body["phase"], "collections");
        assert!(body["elapsed_ms"].is_u64(), "{body}");
    }
    let (status, retry, body) = get(&client, http, "/v1/collections");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(retry.as_deref(), Some("1"));
    assert_eq!(body["code"], "server.starting");
    assert_eq!(body["retryable"], true);

    std::fs::write(temp.path().join("release"), b"go").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let body = loop {
        let (status, _, body) = get(&client, http, "/health");
        if status == StatusCode::OK {
            break body;
        }
        assert_eq!(body["status"], "starting", "{body}");
        assert!(Instant::now() < deadline, "server never became ready");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(body["status"], "ok");
    let (status, _, _) = get(&client, http, "/v1/collections");
    assert_eq!(status, StatusCode::OK);

    let signal = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(signal.success());
    assert!(child.wait().unwrap().success());
}

#[test]
fn failed_open_still_exits_non_zero_with_the_open_error() {
    let temp = TempDir::new().unwrap();
    let data = temp.path().join("data");
    let child = spawn(
        &data,
        unused_address(),
        "error:db_open.relational",
        temp.path(),
        Stdio::piped(),
    );
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("failed to open data dir"), "{stderr}");
    assert!(
        stderr.contains("injected failpoint db_open.relational"),
        "{stderr}"
    );
}
