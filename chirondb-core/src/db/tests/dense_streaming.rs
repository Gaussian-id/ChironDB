use super::*;

fn request(filter: Option<Filter>, name: Option<&str>, payload: bool) -> SearchRequest {
    SearchRequest {
        vector: vec![1.0, 2.0],
        vector_name: name.map(str::to_string),
        k: 7,
        filter,
        graph: None,
        budget_ms: None,
        consistency: None,
        ef_search: None,
        recall_target: Some(1.0),
        with_payload: Some(payload),
    }
}

fn check(db: &Db, points: &HashMap<String, Point>) {
    let filters = [
        None,
        Some(Filter(json!({"tenant": "a"}))),
        Some(Filter(json!({"tenant": {"in": ["a", "b"]}}))),
        Some(Filter(json!({"price": {"gte": 5, "lte": 6}}))),
        Some(Filter(json!({"literal.path": "right"}))),
        Some(Filter(json!({"nested.value": 1}))),
        Some(Filter(json!({"tenant": "absent"}))),
    ];
    for filter in filters {
        for name in [None, Some("named")] {
            for payload in [false, true] {
                let request = request(filter.clone(), name, payload);
                let mut oracle: Vec<_> = points
                    .values()
                    .filter(|point| {
                        filter
                            .as_ref()
                            .is_none_or(|filter| filter.matches(&point.payload))
                    })
                    .filter_map(|point| {
                        let vector = crate::search::point_vector(point, name)?;
                        Some((
                            point.id.clone(),
                            DistanceMetric::L2.score(&request.vector, vector).unwrap(),
                        ))
                    })
                    .collect();
                oracle.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                oracle.truncate(7);
                let result = db.search("docs", request).unwrap();
                assert!(!result.degraded);
                assert_eq!(
                    result
                        .hits
                        .iter()
                        .map(|hit| (hit.id.clone(), hit.score))
                        .collect::<Vec<_>>(),
                    oracle,
                    "filter={filter:?}, named={name:?}"
                );
                for hit in result.hits {
                    assert_eq!(
                        hit.payload,
                        if payload {
                            points[&hit.id].payload.clone()
                        } else {
                            serde_json::Value::Null
                        }
                    );
                }
            }
        }
    }
}

#[test]
fn dense_streaming_preserves_filters_scores_visibility_and_named_vectors_after_reopen() {
    lifecycle(false);
}

#[test]
fn partial_named_vectors_match_exact_filtered_oracle_after_reopen() {
    lifecycle(true);
}

const OVERWRITE_DIM: usize = 32;

fn overwrite_vector(seed: u64) -> Vec<f32> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..OVERWRITE_DIM)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 40) as f32 / (1u64 << 23) as f32 - 1.0
        })
        .collect()
}

fn overwrite_points(pass: u64) -> Vec<Point> {
    (0..crate::h2qg::HNSW_THRESHOLD as u64)
        .map(|i| Point {
            id: format!("p{i:05}"),
            vector: overwrite_vector(pass * 1_000_003 + i + 1),
            vectors: HashMap::new(),
            sparse_vector: None,
            payload: serde_json::Value::Null,
        })
        .collect()
}

fn overwrite_search(
    db: &Db,
    vector: Vec<f32>,
    k: usize,
    recall_target: Option<f32>,
) -> Vec<String> {
    let response = db
        .search(
            "docs",
            SearchRequest {
                vector,
                vector_name: None,
                k,
                filter: None,
                graph: None,
                budget_ms: None,
                consistency: None,
                ef_search: None,
                recall_target,
                with_payload: Some(false),
            },
        )
        .unwrap();
    assert!(!response.degraded);
    response.hits.into_iter().map(|hit| hit.id).collect()
}

/// Mean recall@10 of 50 fixed queries against a brute-force cosine oracle.
fn overwrite_recall(db: &Db, points: &[Point]) -> f64 {
    let queries = 50;
    let mut found = 0;
    for q in 0..queries {
        let query = overwrite_vector(0xDEAD_BEEF + q);
        let mut oracle: Vec<_> = points
            .iter()
            .map(|p| {
                let score = DistanceMetric::Cosine.score(&query, &p.vector).unwrap();
                (p.id.clone(), score)
            })
            .collect();
        oracle.sort_by(|a, b| b.1.total_cmp(&a.1));
        let truth: HashSet<_> = oracle.into_iter().take(10).map(|(id, _)| id).collect();
        found += overwrite_search(db, query, 10, None)
            .iter()
            .filter(|id| truth.contains(*id))
            .count();
    }
    found as f64 / (queries as f64 * 10.0)
}

/// Builds an indexed streamer, then overwrites every id once with a new vector.
fn overwrite_fixture(temp: &TempDir) -> (Db, Vec<Point>) {
    let db = Db::open(temp.path()).unwrap();
    let mut config = ls_vec_config("docs");
    config.vector_dim = OVERWRITE_DIM;
    config.metric = DistanceMetric::Cosine;
    db.create_collection(config).unwrap();
    let original = overwrite_points(0);
    db.upsert("docs", original.clone()).unwrap();
    let coll = db.get_coll("docs").unwrap();
    wait_for_h2qg(&coll, BACKGROUND_INDEX_TEST_TIMEOUT);
    let before = overwrite_recall(&db, &original);
    assert!(before >= 0.9, "baseline indexed recall@10 = {before}");

    let current = overwrite_points(1);
    db.upsert("docs", current.clone()).unwrap();
    {
        let collection = coll.read();
        // Pin the failing shape: one streamer, its mini-HNSW, nothing sealed.
        assert!(collection.sealing.is_none() && collection.searchers.is_empty());
        assert!(!collection.index_build_in_flight);
        let h2qg = collection.streamer.hnsw.as_ref().unwrap();
        assert_eq!(
            crate::index::IndexBackend::indexed_points(h2qg),
            collection.streamer.points.len()
        );
    }
    (db, current)
}

#[test]
fn overwritten_points_are_found_by_their_new_vectors() {
    if run_background_index_fixture_in_child(
        "dense_streaming::overwritten_points_are_found_by_their_new_vectors",
    ) {
        return;
    }
    let temp = TempDir::new().unwrap();
    let (db, current) = overwrite_fixture(&temp);
    let after = overwrite_recall(&db, &current);
    assert!(
        after >= 0.9,
        "recall@10 after overwriting every point = {after}"
    );
}

#[test]
fn overwritten_point_is_returned_for_its_exact_new_vector() {
    if run_background_index_fixture_in_child(
        "dense_streaming::overwritten_point_is_returned_for_its_exact_new_vector",
    ) {
        return;
    }
    let temp = TempDir::new().unwrap();
    let (db, current) = overwrite_fixture(&temp);
    assert_self_queries_hit(&db, &current);
}

/// Every 500th point, queried by its exact current vector, must rank first.
fn assert_self_queries_hit(db: &Db, points: &[Point]) {
    let missed: Vec<_> = points
        .iter()
        .step_by(500)
        .filter(|p| {
            let hits = overwrite_search(db, p.vector.clone(), 1, Some(1.0));
            hits.first() != Some(&p.id)
        })
        .map(|p| p.id.clone())
        .collect();
    assert!(
        missed.is_empty(),
        "self-query with recall_target=1.0 missed {} of 20: {missed:?}",
        missed.len()
    );
}

#[test]
fn overwrites_during_background_build_are_reindexed() {
    if run_background_index_fixture_in_child(
        "dense_streaming::overwrites_during_background_build_are_reindexed",
    ) {
        return;
    }
    let temp = TempDir::new().unwrap();
    let db = Db::open(temp.path()).unwrap();
    let mut config = ls_vec_config("docs");
    config.vector_dim = OVERWRITE_DIM;
    config.metric = DistanceMetric::Cosine;
    db.create_collection(config).unwrap();
    db.upsert("docs", overwrite_points(0)).unwrap();
    let coll = db.get_coll("docs").unwrap();
    // The build snapshots its points right after staging and then needs
    // seconds for 10K points, so this overwrite lands after the snapshot.
    std::thread::sleep(Duration::from_millis(500));
    {
        let collection = coll.read();
        assert!(
            collection.index_build_in_flight && collection.streamer.hnsw.is_none(),
            "the overwrite must land inside the build window"
        );
    }
    let current = overwrite_points(1);
    db.upsert("docs", current.clone()).unwrap();
    wait_for_h2qg(&coll, BACKGROUND_INDEX_TEST_TIMEOUT);
    assert_self_queries_hit(&db, &current);
    let recall = overwrite_recall(&db, &current);
    assert!(
        recall >= 0.9,
        "recall@10 after build-window overwrite = {recall}"
    );
}

#[test]
fn repeated_overwrites_trigger_streamer_rebuild() {
    if run_background_index_fixture_in_child(
        "dense_streaming::repeated_overwrites_trigger_streamer_rebuild",
    ) {
        return;
    }
    let temp = TempDir::new().unwrap();
    let (db, mut current) = overwrite_fixture(&temp);
    for pass in 2..=3 {
        current = overwrite_points(pass);
        db.upsert("docs", current.clone()).unwrap();
    }
    let coll = db.get_coll("docs").unwrap();
    wait_for_h2qg(&coll, BACKGROUND_INDEX_TEST_TIMEOUT);
    {
        let collection = coll.read();
        let h2qg = collection.streamer.hnsw.as_ref().unwrap();
        // Without a rebuild, three overwrite passes leave 4 nodes per live id.
        assert!(
            h2qg.cells() <= 2 * h2qg.indexed_points(),
            "ghost nodes unbounded: {} graph nodes for {} live ids",
            h2qg.cells(),
            h2qg.indexed_points()
        );
    }
    assert_self_queries_hit(&db, &current);
    let recall = overwrite_recall(&db, &current);
    assert!(
        recall >= 0.9,
        "recall@10 after three overwrite passes = {recall}"
    );
}

fn lifecycle(partial_named: bool) {
    crate::relational::wal_decode::with_isolated_test_storage(|| {
        let temp = TempDir::new().unwrap();
        let db = Db::open(temp.path()).unwrap();
        let config: CollectionConfig = serde_json::from_value(json!({
            "name":"docs", "vector_dim":2, "metric":"l2", "shards":1, "replicas":1,
            "named_vector_dims":{"named":2}
        }))
        .unwrap();
        db.create_collection(config).unwrap();
        let mut points: HashMap<_, _> = (0usize..257)
            .map(|i| {
                let point = Point {
                    id: format!("p{i:04}"),
                    vector: vec![(i % 7) as f32, 1.0],
                    vectors: if partial_named && i.is_multiple_of(3) {
                        HashMap::new()
                    } else {
                        HashMap::from([("named".into(), vec![1.0, (i % 7) as f32])])
                    },
                    sparse_vector: None,
                    payload: json!({"tenant": if i.is_multiple_of(2) {"a"} else {"b"},
                    "price": if i.is_multiple_of(2) {json!([1,10])} else {json!([5])},
                    "literal.path": "wrong", "literal":{"path":"right"},
                    "nested":{"value":i%2}, "body":"x".repeat(1024)}),
                };
                (point.id.clone(), point)
            })
            .collect();
        db.upsert("docs", points.values().cloned().collect())
            .unwrap();
        check(&db, &points);
        db.compact_collection("docs").unwrap();
        check(&db, &points);
        let mut updated = points["p0000"].clone();
        updated.payload = json!({"tenant":"b", "price":[5], "literal.path":"right"});
        updated.vector = vec![3.0, 1.0];
        db.upsert("docs", vec![updated.clone()]).unwrap();
        points.insert(updated.id.clone(), updated);
        db.delete("docs", &["p0001".into()]).unwrap();
        points.remove("p0001");
        check(&db, &points);
        drop(db);
        let reopened = Db::open(temp.path()).unwrap();
        check(&reopened, &points);
        reopened.compact_collection("docs").unwrap();
        check(&reopened, &points);
    });
}
