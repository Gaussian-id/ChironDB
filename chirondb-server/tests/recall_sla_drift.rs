//! P3 — recall SLA drift monitor integration test.
//!
//! Locks in:
//!   - `CollectionConfig::recall_sla` round-trips through create_collection.
//!   - `validate_config` rejects out-of-range SLAs.
//!   - `Db::check_recall_drift` on a collection without `recall_sla` is a
//!     no-op (returns `Ok(None)`).
//!   - Unverified evidence is distinct from a measured healthy policy, even
//!     for small collections; stored-point probes do not certify the SLA.
//!   - `Db::check_recall_drift_all` returns the list of breaches across
//!     collections.
//!   - When a breach fires, the audit log gains a `recall_sla_breach` record
//!     whose chained hash verifies.

use chirondb::db::{RecallHealth, RecallUnverifiedReason};
use chirondb::{CollectionConfig, Db, DistanceMetric, Point, SearchRequest};
use chirondb_core::audit::verify_hash_chain;
use serde_json::json;
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn lcg_vector(seed: u64, dim: usize) -> Vec<f32> {
    let mut state = seed ^ 0x517c_c1b7_2722_0a95;
    (0..dim)
        .map(|_| {
            state = state
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493);
            let v = ((state >> 32) as u32) as f32 / u32::MAX as f32;
            v * 2.0 - 1.0
        })
        .collect()
}

fn collection_config(name: &str, dim: usize, recall_sla: Option<f32>) -> CollectionConfig {
    CollectionConfig {
        name: name.to_string(),
        vector_dim: dim,
        metric: DistanceMetric::Cosine,
        shards: 1,
        replicas: 1,
        quantization: None,
        payload_schema: Default::default(),
        named_vector_dims: Default::default(),
        hnsw_m: None,
        hnsw_ef_construction: None,
        hnsw_ef_search: None,
        recall_sla,
        max_vector_norm: None,
        max_sparse_nnz: None,
        max_sparse_weight: None,
        index_kind: None,
        streamer_max_bytes: 0,
        text_analyzer: Default::default(),
    }
}

fn populate(db: &Db, coll: &str, n: usize, dim: usize) {
    let points: Vec<Point> = (0..n)
        .map(|i| Point {
            id: format!("p{i:08}"),
            vector: lcg_vector(i as u64, dim),
            vectors: Default::default(),
            sparse_vector: None,
            payload: json!({"bucket": i % 4}),
        })
        .collect();
    db.upsert(coll, points).unwrap();
}

#[test]
fn create_collection_accepts_in_range_recall_sla() {
    let dir = TempDir::new().expect("tempdir");
    let db = Db::open(dir.path()).expect("open db");
    let returned = db
        .create_collection(collection_config("sla_in_range", 16, Some(0.95)))
        .expect("create with SLA");
    assert_eq!(returned.recall_sla, Some(0.95));
}

#[test]
fn create_collection_rejects_out_of_range_recall_sla() {
    let dir = TempDir::new().expect("tempdir");
    let db = Db::open(dir.path()).expect("open db");
    let too_low = db.create_collection(collection_config("sla_too_low", 16, Some(0.4)));
    assert!(too_low.is_err(), "0.4 < 0.5 must be rejected");
    let too_high = db.create_collection(collection_config("sla_too_high", 16, Some(1.5)));
    assert!(too_high.is_err(), "1.5 > 1.0 must be rejected");
    let nan = db.create_collection(collection_config("sla_nan", 16, Some(f32::NAN)));
    assert!(nan.is_err(), "NaN must be rejected");
}

#[test]
fn check_drift_returns_none_when_sla_unset() {
    let dir = TempDir::new().expect("tempdir");
    let db = Db::open(dir.path()).expect("open db");
    db.create_collection(collection_config("no_sla", 8, None))
        .expect("create");
    populate(&db, "no_sla", 100, 8);
    let report = db.check_recall_drift("no_sla").expect("check");
    assert!(report.is_none(), "no SLA → no monitoring → no report");
}

#[test]
fn no_held_out_evidence_is_unverified_until_independently_measured() {
    let dir = TempDir::new().expect("tempdir");
    let db = Db::open(dir.path()).expect("open db");
    db.create_collection(collection_config("flat_with_sla", 8, Some(0.95)))
        .expect("create");
    populate(&db, "flat_with_sla", 256, 8);
    db.calibrate_collection("flat_with_sla", 10, 16).unwrap();
    assert_eq!(
        db.recall_status("flat_with_sla", 10).unwrap().health,
        RecallHealth::Unverified
    );
    assert!(db.check_recall_drift("flat_with_sla").is_err());
    let fitting = probes(80_000, 16, 8);
    let validation = probes(90_000, 16, 8);
    let report = db
        .calibrate_collection_with_queries("flat_with_sla", 10, &fitting, &validation)
        .unwrap();
    assert_eq!(report.validation.health, RecallHealth::Healthy);
    assert_eq!(report.validation.observed_recall, Some(1.0));
    assert!(db.check_recall_drift("flat_with_sla").unwrap().is_none());
}

fn probes(start: u64, n: usize, dim: usize) -> Vec<Vec<f32>> {
    (start..start + n as u64)
        .map(|seed| lcg_vector(seed, dim))
        .collect()
}

fn independent_recall(
    db: &Db,
    name: &str,
    n: usize,
    dim: usize,
    queries: &[Vec<f32>],
    k: usize,
) -> f32 {
    let points = probes(0, n, dim);
    let mut matched = 0;
    for query in queries {
        let query_norm = query
            .iter()
            .map(|x| f64::from(*x).powi(2))
            .sum::<f64>()
            .sqrt();
        let mut exact: Vec<_> = points
            .iter()
            .enumerate()
            .map(|(id, vector)| {
                let norm = vector
                    .iter()
                    .map(|x| f64::from(*x).powi(2))
                    .sum::<f64>()
                    .sqrt();
                let score = query
                    .iter()
                    .zip(vector)
                    .map(|(a, b)| f64::from(*a) * f64::from(*b))
                    .sum::<f64>()
                    / (query_norm * norm);
                (id, score)
            })
            .collect();
        exact.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        assert!(
            exact[k - 1].1 - exact[k].1 > 1e-7,
            "fixture requires a tie-free boundary"
        );
        let expected: HashSet<_> = exact
            .into_iter()
            .take(k)
            .map(|(id, _)| format!("p{id:08}"))
            .collect();
        let actual = db
            .search(
                name,
                SearchRequest {
                    graph: None,
                    vector: query.clone(),
                    vector_name: None,
                    k,
                    filter: None,
                    budget_ms: None,
                    consistency: None,
                    ef_search: None,
                    recall_target: None,
                    with_payload: Some(false),
                },
            )
            .unwrap();
        let actual: HashSet<_> = actual.hits.into_iter().map(|hit| hit.id).collect();
        assert_eq!(actual.len(), k);
        matched += expected.intersection(&actual).count();
    }
    matched as f32 / (queries.len() * k) as f32
}

#[test]
fn real_ann_breach_measures_the_served_policy_and_writes_durable_evidence() {
    let dir = TempDir::new().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let name = "ann_breach";
    let dim = 64;
    let n = 12_000;
    let mut config = collection_config(name, dim, Some(0.99));
    config.hnsw_ef_search = Some(10);
    db.create_collection(config).unwrap();
    populate(&db, name, n, dim);
    // Allow bounded debug graph setup without changing the breach assertions.
    let setup_seconds = if cfg!(debug_assertions) { 600 } else { 120 };
    let deadline = Instant::now() + Duration::from_secs(setup_seconds);
    loop {
        let status = db.index_status(name).unwrap();
        if !status.build_in_flight && status.indexed_points == n {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "real ANN fixture not ready: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let fitting = probes(80_000, 24, dim);
    let validation = probes(90_000, 24, dim);
    let calibrated = db
        .calibrate_collection_with_queries(name, 10, &fitting, &validation)
        .unwrap();
    assert_eq!(
        calibrated.validation.active_ef, 10,
        "collection override is actual served work"
    );
    assert_eq!(calibrated.validation.health, RecallHealth::Breached);
    let independent = independent_recall(&db, name, n, dim, &validation, 10);
    assert!((calibrated.validation.observed_recall.unwrap() - independent).abs() < 1e-6);
    let drift = db
        .check_recall_drift(name)
        .unwrap()
        .expect("measured ANN breach");
    assert_eq!(drift.active_ef, 10);
    assert!((drift.observed_recall_at_active_ef - independent).abs() < 1e-6);
    let events = std::fs::read_to_string(dir.path().join("audit/audit.jsonl")).unwrap();
    let event = events
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|event| event["operation"] == "recall_sla_breach" && event["outcome"] == "success")
        .expect("durable breach event");
    assert_eq!(event["details"]["active_ef"], 10);
    assert_eq!(event["details"]["validation_queries"], 24);
    assert!(
        (event["details"]["observed_recall_at_active_ef"]
            .as_f64()
            .unwrap()
            - f64::from(independent))
        .abs()
            < 1e-6
    );
    verify_hash_chain(dir.path()).unwrap();
}

#[test]
fn mutation_compaction_and_reopen_cannot_reuse_stale_evidence() {
    let dir = TempDir::new().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let name = "generation";
    db.create_collection(collection_config(name, 8, Some(0.95)))
        .unwrap();
    populate(&db, name, 128, 8);
    let fitting = probes(80_000, 16, 8);
    let validation = probes(90_000, 16, 8);
    let first = db
        .calibrate_collection_with_queries(name, 10, &fitting, &validation)
        .unwrap();
    assert_eq!(first.validation.health, RecallHealth::Healthy);
    // Replacing a vector keeps the point count constant: count alone is not a generation.
    db.upsert(
        name,
        vec![Point {
            id: "p00000000".into(),
            vector: lcg_vector(50_000, 8),
            vectors: Default::default(),
            sparse_vector: None,
            payload: json!({}),
        }],
    )
    .unwrap();
    let stale = db.recall_status(name, 10).unwrap();
    assert_eq!(stale.health, RecallHealth::Unverified);
    assert_eq!(stale.reason, Some(RecallUnverifiedReason::StaleGeneration));
    assert!(stale.generation > first.validation.generation);
    assert!(db.check_recall_drift(name).is_err());
    let refreshed = db
        .calibrate_collection_with_queries(name, 10, &fitting, &validation)
        .unwrap();
    assert_eq!(refreshed.validation.health, RecallHealth::Healthy);
    assert!(db.check_recall_drift(name).unwrap().is_none());
    db.delete(name, &["p00000001".into()]).unwrap();
    assert_eq!(
        db.recall_status(name, 10).unwrap().health,
        RecallHealth::Unverified
    );
    db.calibrate_collection_with_queries(name, 10, &fitting, &validation)
        .unwrap();
    db.compact_collection(name).unwrap();
    assert_eq!(
        db.recall_status(name, 10).unwrap().reason,
        Some(RecallUnverifiedReason::StaleGeneration)
    );
    drop(db);
    let reopened = Db::open(dir.path()).unwrap();
    assert_eq!(
        reopened.recall_status(name, 10).unwrap().reason,
        Some(RecallUnverifiedReason::NoHeldOutQueries)
    );
}

#[test]
fn validation_rejects_self_queries_overlap_and_nonfinite_values() {
    let dir = TempDir::new().unwrap();
    let db = Db::open(dir.path()).unwrap();
    db.create_collection(collection_config("query_scope", 8, Some(0.95)))
        .unwrap();
    populate(&db, "query_scope", 128, 8);
    let fitting = probes(80_000, 8, 8);
    let validation = probes(90_000, 8, 8);
    assert!(
        db.calibrate_collection_with_queries("query_scope", 10, &fitting, &fitting)
            .is_err()
    );
    assert!(
        db.calibrate_collection_with_queries("query_scope", 10, &probes(0, 8, 8), &validation)
            .is_err()
    );
    assert!(
        db.calibrate_collection_with_queries("query_scope", 10, &fitting, &[])
            .is_err()
    );
    let mut invalid = validation;
    invalid[0][0] = f32::NAN;
    assert!(
        db.calibrate_collection_with_queries("query_scope", 10, &fitting, &invalid)
            .is_err()
    );
    assert_eq!(
        db.recall_status("query_scope", 10).unwrap().health,
        RecallHealth::Unverified
    );
}

#[test]
fn check_drift_all_returns_empty_when_no_breaches() {
    let dir = TempDir::new().expect("tempdir");
    let db = Db::open(dir.path()).expect("open db");
    db.create_collection(collection_config("a", 8, Some(0.95)))
        .expect("create a");
    db.create_collection(collection_config("b", 8, None))
        .expect("create b");
    populate(&db, "a", 64, 8);
    populate(&db, "b", 64, 8);
    let breaches = db.check_recall_drift_all();
    assert!(
        breaches.is_empty(),
        "no breaches on flat collections, got {breaches:?}"
    );
}

#[test]
fn audit_chain_remains_verifiable_after_drift_sweep() {
    let dir = TempDir::new().expect("tempdir");
    let db = Db::open(dir.path()).expect("open db");
    db.create_collection(collection_config("audit_check", 8, Some(0.95)))
        .expect("create");
    populate(&db, "audit_check", 128, 8);
    let _ = db.check_recall_drift_all();
    verify_hash_chain(dir.path()).expect("audit chain stays valid after drift sweep");
}
