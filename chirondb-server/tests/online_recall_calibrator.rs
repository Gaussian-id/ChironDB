//! PC-3: online recall calibrator.
//!
//! Locks in:
//!   - `Db::calibrate_collection` returns a monotone non-decreasing
//!     `(ef_search, recall)` curve.
//!   - Diagnostic self-query calibration does not certify the SLA or silently
//!     retune the default policy. External held-out queries check real recall.
//!   - Calibration on a sub-HNSW-threshold (flat) collection short-circuits
//!     to a single (k, 1.0) curve point.

use chirondb::{CollectionConfig, Db, DistanceMetric, Point, SearchRequest};
use serde_json::json;
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tempfile::TempDir;

// Independent calibration fixtures share the process-wide storage quota.
// Serialize only setup, retaining each original atomic bulk request and oracle.
// Calibration/search and dedicated writer concurrency tests remain concurrent.
static FIXTURE_LOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

fn build(n: usize, dim: usize) -> (TempDir, Db, &'static str, Vec<Point>) {
    // The guard serializes setup and contains no shared fixture data; each case
    // owns its TempDir and Db. Recovering this unit lock prevents one failed
    // case from turning independent cases into mutex-poison failures.
    let _load = FIXTURE_LOAD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = TempDir::new().expect("tempdir");
    let db = Db::open(dir.path()).expect("open db");
    let coll = "pc3_calibrate";

    db.create_collection(CollectionConfig {
        name: coll.to_string(),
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
        recall_sla: None,
        max_vector_norm: None,
        max_sparse_nnz: None,
        max_sparse_weight: None,
        index_kind: None,
        streamer_max_bytes: 0,
        text_analyzer: Default::default(),
    })
    .expect("create collection");

    let points: Vec<Point> = (0..n)
        .map(|i| Point {
            id: format!("p{i:08}"),
            vector: lcg_vector(i as u64, dim),
            vectors: Default::default(),
            sparse_vector: None,
            payload: json!({"bucket": i % 8}),
        })
        .collect();
    db.upsert(coll, points.clone()).unwrap();
    if n >= 10_000 {
        // Debug graph construction is substantially slower than release. This
        // bounded setup allowance does not change any recall assertion.
        let setup_seconds = if cfg!(debug_assertions) { 600 } else { 120 };
        let deadline = Instant::now() + Duration::from_secs(setup_seconds);
        loop {
            let status = db.index_status(coll).expect("index status");
            if !status.build_in_flight && status.indexed_points == n {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "ANN fixture was not ready: {status:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    (dir, db, coll, points)
}

// Deliberately independent f64 cosine oracle. Sorting by ID only resolves exact
// ties deterministically; the fixture's held-out queries have no boundary ties.
fn exact_ids(points: &[Point], query: &[f32], k: usize) -> HashSet<String> {
    let query_norm = query
        .iter()
        .map(|v| f64::from(*v).powi(2))
        .sum::<f64>()
        .sqrt();
    let mut scored: Vec<_> = points
        .iter()
        .map(|point| {
            let norm = point
                .vector
                .iter()
                .map(|v| f64::from(*v).powi(2))
                .sum::<f64>()
                .sqrt();
            let dot = point
                .vector
                .iter()
                .zip(query)
                .map(|(a, b)| f64::from(*a) * f64::from(*b))
                .sum::<f64>();
            (point.id.clone(), dot / (query_norm * norm))
        })
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    assert!(
        scored[k - 1].1 - scored[k].1 > 1e-7,
        "oracle boundary tie requires explicit tie treatment"
    );
    scored.into_iter().take(k).map(|(id, _)| id).collect()
}

#[test]
fn calibration_returns_monotone_curve() {
    let dim = 64;
    let (_dir, db, coll, _) = build(12_000, dim);

    let curve = db.calibrate_collection(coll, 10, 16).expect("calibrate");
    assert!(!curve.is_empty(), "curve must not be empty");
    let lower_cost_estimate = chirondb::h2qg::ef_search_for_recall_target(10, 0.95, 12_000, dim);
    assert!(
        curve.iter().any(|(ef, _)| *ef == lower_cost_estimate),
        "fitting must retain lower-cost candidates before validation"
    );

    // Sorted ascending by ef_search.
    for w in curve.windows(2) {
        assert!(w[0].0 <= w[1].0, "ef_search must be ascending: {:?}", curve);
    }

    // Recall must be non-decreasing in ef_search (modulo float rounding noise).
    for w in curve.windows(2) {
        assert!(
            w[1].1 + 1e-6 >= w[0].1,
            "recall must be monotone non-decreasing in ef_search: {:?}",
            curve
        );
    }

    // Recall at the largest ef_search should reach the recall_golden floor.
    let max_recall = curve.last().unwrap().1;
    assert!(
        max_recall >= 0.95,
        "max-ef recall {max_recall} below sanity floor 0.95"
    );
}

#[test]
fn flat_collection_calibration_returns_perfect_recall_curve() {
    let dim = 32;
    let n = 500; // < HNSW_THRESHOLD (10_000) → flat mode
    let (_dir, db, coll, _) = build(n, dim);

    let curve = db.calibrate_collection(coll, 5, 8).expect("calibrate");
    assert_eq!(curve.len(), 1, "flat-mode curve must have one point");
    assert_eq!(curve[0].1, 1.0, "flat mode must report recall 1.0");
}

#[test]
fn calibrated_search_meets_target_on_independent_queries() {
    let dim = 64;
    let k = 10;
    let (_dir, db, coll, points) = build(12_000, dim);
    db.calibrate_collection(coll, k, 16).expect("calibrate");

    // These queries are not stored vectors or calibration probes. Returning k
    // hits does not establish recall; compare every result to an exact oracle.
    let queries = 32;
    let mut matched = 0;
    for seed in 90_000..90_000 + queries {
        let query = lcg_vector(seed, dim);
        let expected = exact_ids(&points, &query, k);
        let response = db
            .search(
                coll,
                SearchRequest {
                    graph: None,
                    vector: query,
                    vector_name: None,
                    k,
                    filter: None,
                    budget_ms: None,
                    consistency: None,
                    ef_search: None,
                    recall_target: Some(0.95),
                    with_payload: Some(false),
                },
            )
            .expect("search");
        let returned: HashSet<_> = response.hits.iter().map(|hit| hit.id.as_str()).collect();
        assert_eq!(returned.len(), k, "short or duplicate results");
        matched += expected
            .iter()
            .filter(|id| returned.contains(id.as_str()))
            .count();
    }
    let mean = matched as f64 / (queries as usize * k) as f64;
    assert!(
        mean >= 0.95,
        "held-out mean recall@{k} {mean:.6} < .95 ({matched} gold hits)"
    );
}

#[test]
fn calibration_rejects_zero_query_count_or_zero_k() {
    let (_dir, db, coll, _) = build(128, 8);
    for (k, samples) in [(0, 8), (10, 0)] {
        assert!(
            db.calibrate_collection(coll, k, samples).is_err(),
            "empty calibration is unverified, not perfect recall: k={k} samples={samples}"
        );
    }
}
