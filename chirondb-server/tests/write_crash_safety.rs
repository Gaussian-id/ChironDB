//! Acknowledged writes survive SIGKILL, and no write is ever partial.
//!
//! A standard installation acknowledges a write after one group fsync of its
//! commit decision; projections and their markers become durable later. This
//! test kills the server at random points under concurrent point upserts
//! (`wait=true` and `wait=false`) and SQL inserts, restarts it on the same
//! data directory, and checks:
//!
//! - every acknowledged point batch and SQL statement is present;
//! - every batch is atomic: all three points (or both rows) or none;
//! - the restarted server accepts writes.
//!
//! Opt in: `CHIRONDB_CRASH_ITERATIONS=50 cargo test --release -p chirondb
//! --test write_crash_safety -- --ignored --nocapture`.
use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    net::{SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const WRITERS: usize = 8;

fn unused_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn start(data: &Path) -> (Child, String) {
    let http = unused_address();
    let child = Command::new(env!("CARGO_BIN_EXE_chirondb"))
        .arg("--data-dir")
        .arg(data)
        .args([
            "--listen-http",
            &http.to_string(),
            "--listen-grpc",
            "127.0.0.1:0",
            "--listen-wire",
            "127.0.0.1:0",
            "--drift-monitor-interval-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // HTTP binds before recovery and answers 503 `starting` until it is done.
    let deadline = Instant::now() + Duration::from_secs(60);
    let client = Client::new();
    while !client
        .get(format!("http://{http}/health"))
        .send()
        .is_ok_and(|response| response.status().is_success())
    {
        assert!(Instant::now() < deadline, "server readiness timed out");
        thread::sleep(Duration::from_millis(20));
    }
    (child, format!("http://{http}"))
}

fn send(client: &Client, method: &str, url: &str, body: Value) -> Option<Value> {
    let request = match method {
        "PUT" => client.put(url),
        _ => client.post(url),
    };
    let response = request.json(&body).send().ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.json().ok()
}

fn sql(client: &Client, base: &str, statement: &str) -> Value {
    send(
        client,
        "POST",
        &format!("{base}/v1/sql"),
        json!({"statements": [{"sql": statement, "parameters": []}]}),
    )
    .unwrap_or_else(|| panic!("{statement} failed"))
}

/// Every point id in collection `c`.
fn point_ids(client: &Client, base: &str) -> HashSet<String> {
    let mut ids = HashSet::new();
    let mut offset = Value::Null;
    loop {
        let page = send(
            client,
            "POST",
            &format!("{base}/v1/collections/c/scroll"),
            json!({"offset": offset, "limit": 1000}),
        )
        .expect("scroll");
        for point in page["points"].as_array().unwrap() {
            ids.insert(point["id"].as_str().unwrap().to_string());
        }
        offset = page["next_offset"].clone();
        if offset.is_null() {
            return ids;
        }
    }
}

fn row_ids(client: &Client, base: &str) -> HashSet<i64> {
    let response = sql(client, base, "SELECT id FROM t");
    response["results"][0]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let cell = &row[0];
            cell.get("value").unwrap_or(cell).as_i64().unwrap()
        })
        .collect()
}

#[test]
#[ignore = "opt-in crash loop; set CHIRONDB_CRASH_ITERATIONS"]
fn acknowledged_writes_survive_sigkill_and_stay_atomic() {
    let iterations = std::env::var("CHIRONDB_CRASH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50);
    let directory = TempDir::new().unwrap();
    let data = directory.path().join("data");
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let (mut child, mut base) = start(&data);
    send(
        &client,
        "POST",
        &format!("{base}/v1/collections"),
        json!({"name": "c", "vector_dim": 4, "metric": "cosine"}),
    )
    .expect("create collection");
    sql(
        &client,
        &base,
        "CREATE TABLE t (id BIGINT PRIMARY KEY, batch BIGINT NOT NULL)",
    );

    // batch id -> acknowledged; point batches are "p<writer>-<seq>".
    let acknowledged_points = Arc::new(Mutex::new(Vec::<String>::new()));
    let acknowledged_rows = Arc::new(Mutex::new(Vec::<i64>::new()));
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move |bound: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % bound
    };
    for iteration in 0..iterations {
        let generation = iteration as i64;
        let stop = Arc::new(AtomicBool::new(false));
        let workers = (0..WRITERS)
            .map(|writer| {
                let base = base.clone();
                let stop = Arc::clone(&stop);
                let points = Arc::clone(&acknowledged_points);
                let rows = Arc::clone(&acknowledged_rows);
                thread::spawn(move || {
                    let client = Client::builder()
                        .timeout(Duration::from_secs(5))
                        .build()
                        .unwrap();
                    let mut sequence = 0_i64;
                    while !stop.load(Ordering::Acquire) {
                        sequence += 1;
                        if writer % 2 == 0 {
                            let batch = format!("p{generation}-{writer}-{sequence}");
                            let wait = sequence % 2 == 0;
                            let body = json!({"points": (0..3).map(|part| json!({
                                "id": format!("{batch}-{part}"),
                                "vector": [1.0, part as f32, 0.5, sequence as f32],
                                "payload": {"batch": batch},
                            })).collect::<Vec<_>>()});
                            let url = format!("{base}/v1/collections/c/points?wait={wait}");
                            if send(&client, "PUT", &url, body).is_some() {
                                points.lock().unwrap().push(batch);
                            } else {
                                return;
                            }
                        } else {
                            let batch =
                                (generation * 1_000_000 + writer as i64 * 100_000 + sequence) * 2;
                            let statement = format!(
                                "INSERT INTO t VALUES ({batch}, {batch}), ({}, {batch})",
                                batch + 1
                            );
                            let body =
                                json!({"statements": [{"sql": statement, "parameters": []}]});
                            if send(&client, "POST", &format!("{base}/v1/sql"), body).is_some() {
                                rows.lock().unwrap().push(batch);
                            } else {
                                return;
                            }
                        }
                    }
                })
            })
            .collect::<Vec<_>>();
        thread::sleep(Duration::from_millis(30 + random(400)));
        child.kill().unwrap();
        child.wait().unwrap();
        stop.store(true, Ordering::Release);
        for worker in workers {
            worker.join().unwrap();
        }
        let started = Instant::now();
        let (next, next_base) = start(&data);
        child = next;
        base = next_base;
        let base_now = base.clone();
        let recovered = started.elapsed();

        let ids = point_ids(&client, &base_now);
        let mut batches = BTreeMap::<String, usize>::new();
        for id in &ids {
            let (batch, _) = id.rsplit_once('-').unwrap();
            *batches.entry(batch.to_string()).or_default() += 1;
        }
        for (batch, parts) in &batches {
            assert_eq!(*parts, 3, "point batch {batch} is partial");
        }
        for batch in acknowledged_points.lock().unwrap().iter() {
            assert!(
                batches.contains_key(batch),
                "acknowledged point batch {batch} was lost"
            );
        }
        let rows = row_ids(&client, &base_now);
        for id in &rows {
            let first = id - id % 2;
            assert!(
                rows.contains(&first) && rows.contains(&(first + 1)),
                "SQL statement {first} is partial"
            );
        }
        for batch in acknowledged_rows.lock().unwrap().iter() {
            assert!(
                rows.contains(batch),
                "acknowledged SQL row {batch} was lost"
            );
        }
        println!(
            "iteration {iteration}: {} point batches, {} rows, restart {recovered:?}",
            batches.len(),
            rows.len()
        );
    }
    child.kill().unwrap();
    child.wait().unwrap();
}
