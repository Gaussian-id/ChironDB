use super::*;
use serde_json::json;
use tempfile::TempDir;

fn query() -> TextHybridSearchRequest {
    TextHybridSearchRequest {
        vector: vec![1.0, 0.0],
        query: "refund policy".into(),
        text_field: "text".into(),
        k: 5,
        filter: None,
        budget_ms: None,
    }
}
fn point(id: &str, text: &str, tenant: &str) -> Point {
    serde_json::from_value(
        json!({"id":id,"vector":[1.0,0.0],"payload":{"text":text,"tenant_id":tenant}}),
    )
    .unwrap()
}
type Ranking = Vec<(String, f32)>;

#[test]
fn graph_upserts_publish_text_statistics_once_and_preserve_recovery_rankings() {
    let root = TempDir::new().unwrap();
    let reference_root = TempDir::new().unwrap();
    let db = Db::open(root.path()).unwrap();
    let reference = Db::open(reference_root.path()).unwrap();
    for engine in [&db, &reference] {
        engine
            .create_collection(
                serde_json::from_value(json!({"name":"docs","vector_dim":2})).unwrap(),
            )
            .unwrap();
    }
    db.set_graph_lifecycle_scoped("docs", true, true, &TenantScope::system())
        .unwrap();
    for engine in [&db, &reference] {
        engine
            .upsert(
                "docs",
                vec![
                    point("a1", "refund refund", "a"),
                    point("a2", "policy", "a"),
                    point("b1", "refund policy delivery", "b"),
                ],
            )
            .unwrap();
        engine.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    }
    assert_eq!(signature(&db), signature(&reference));
    for engine in [&db, &reference] {
        engine
            .upsert_scoped(
                "docs",
                vec![
                    point("a1", "superseded", "a"),
                    point("a1", "refund policy policy", "a"),
                ],
                true,
                &TenantScope::tenant("alice", "a"),
            )
            .unwrap();
    }
    let expected = signature(&reference);
    assert_eq!(signature(&db), expected);
    drop(db);
    let reopened = Db::open(root.path()).unwrap();
    reopened.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    assert_eq!(signature(&reopened), expected);
}

#[test]
fn replicated_mutations_and_background_seal_preserve_text_statistics() {
    let root = TempDir::new().unwrap();
    let db = Db::open(root.path()).unwrap();
    db.create_collection(
        serde_json::from_value(json!({
            "name":"docs", "vector_dim":2, "streamer_max_bytes":1
        }))
        .unwrap(),
    )
    .unwrap();
    db.apply_legacy_replicated_upsert(
        "docs",
        vec![
            point("a1", "refund refund", "a"),
            point("a2", "policy", "a"),
        ],
    )
    .unwrap();
    db.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    let before = signature(&db);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let coll = db.get_coll("docs").unwrap();
        let collection = coll.read();
        if collection.sealing.is_none() && !collection.searchers.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "background seal did not finish");
        drop(collection);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(before, signature(&db));
    db.apply_legacy_replicated_payload("docs", "a1", json!({"text":"policy newword"}), true)
        .unwrap();
    db.apply_legacy_replicated_upsert("docs", vec![point("a2", "refund policy", "a")])
        .unwrap();
    db.apply_legacy_replicated_delete("docs", &["a1".into()])
        .unwrap();
    let changed = signature(&db);
    assert_eq!(changed.0.len(), 1);
    assert_eq!(changed.1.len(), 1);
    assert_eq!(changed.1[0].0, "a2");
    // Search visibility precedes release of the background seal's root lease.
    let report = db.shutdown(Instant::now() + Duration::from_secs(20));
    assert!(!report.fallback_required, "{report:?}");
    drop(db);
    let db = Db::open(root.path()).unwrap();
    db.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    assert_eq!(changed, signature(&db));
}

fn signature(db: &Db) -> (Ranking, Ranking) {
    let dense = db
        .text_hybrid_search_scoped("docs", query(), &TenantScope::tenant("alice", "a"))
        .unwrap();
    assert!(!dense.degraded);
    let coll = db.get_coll("docs").unwrap();
    let col = coll.read();
    let bm25 =
        col.sparse_index
            .text
            .search("text", "refund policy", Some("a"), 20, &|_| true, &|| false);
    (
        dense
            .hits
            .into_iter()
            .map(|hit| (hit.id, hit.score))
            .collect(),
        bm25.ranked
            .into_iter()
            .map(|hit| (hit.id, hit.score))
            .collect(),
    )
}

#[test]
fn lifecycle_mutations_replay_compaction_snapshot_and_cold() {
    let root = TempDir::new().unwrap();
    let cold = TempDir::new().unwrap();
    let snapshots = TempDir::new().unwrap();
    let db = Db::open_with_cold_object_store(root.path(), Some(cold.path().to_owned())).unwrap();
    db.create_collection(serde_json::from_value(json!({"name":"docs","vector_dim":2})).unwrap())
        .unwrap();
    db.upsert(
        "docs",
        vec![
            point("a1", "refund refund policy", "a"),
            point("a2", "policy delivery", "a"),
            point("b1", "refund", "b"),
        ],
    )
    .unwrap();
    db.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    let initial = signature(&db);
    db.upsert_scoped(
        "docs",
        vec![point("b2", "refund refund refund policy", "b")],
        true,
        &TenantScope::tenant("bob", "b"),
    )
    .unwrap();
    assert_eq!(initial, signature(&db));
    db.compact_collection("docs").unwrap();
    assert_eq!(initial, signature(&db));
    let a = TenantScope::tenant("alice", "a");
    db.set_payload_scoped("docs", "a1", json!({"text":"delivery"}), true, &a)
        .unwrap();
    db.upsert_scoped("docs", vec![point("a2", "refund refund", "a")], true, &a)
        .unwrap();
    db.upsert_scoped("docs", vec![point("remove", "refund", "a")], true, &a)
        .unwrap();
    assert_eq!(
        db.delete_by_filter_scoped("docs", &Filter(json!({"text":"refund"})), false, &a)
            .unwrap(),
        1
    );
    let changed = signature(&db);
    assert_eq!(
        changed
            .1
            .iter()
            .map(|hit| hit.0.as_str())
            .collect::<Vec<_>>(),
        ["a2"]
    );
    drop(db);
    let db = Db::open_with_cold_object_store(root.path(), Some(cold.path().to_owned())).unwrap();
    db.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    assert_eq!(changed, signature(&db));
    db.compact_collection("docs").unwrap();
    assert_eq!(changed, signature(&db));
    db.snapshot(snapshots.path().join("saved")).unwrap();
    db.delete_scoped("docs", &["a2".into()], &a).unwrap();
    assert!(signature(&db).1.is_empty());
    db.restore(snapshots.path().join("saved")).unwrap();
    db.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    assert_eq!(changed, signature(&db));
    db.tier_collection_to_cold("docs").unwrap();
    assert_eq!(changed, signature(&db));
    drop(db);
    let db = Db::open_with_cold_object_store(root.path(), Some(cold.path().to_owned())).unwrap();
    db.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    assert_eq!(changed, signature(&db));
}

#[test]
fn field_membership_tenant_filter_and_precancelled_search() {
    let root = TempDir::new().unwrap();
    let db = Db::open(root.path()).unwrap();
    db.create_collection(serde_json::from_value(json!({"name":"docs","vector_dim":2})).unwrap())
        .unwrap();
    let mut missing = point("missing", "refund", "a");
    missing.payload.as_object_mut().unwrap().remove("text");
    db.upsert(
        "docs",
        vec![
            missing,
            point("allowed", "", "a"),
            point("foreign", "refund", "b"),
        ],
    )
    .unwrap();
    db.set_tenant_enforcement(crate::TenantEnforcement::Enforced);
    let scope = TenantScope::tenant("alice", "a");
    let found = db
        .text_hybrid_search_scoped("docs", query(), &scope)
        .unwrap();
    assert_eq!(
        found
            .hits
            .iter()
            .map(|hit| hit.id.as_str())
            .collect::<Vec<_>>(),
        ["allowed"]
    );
    let mut wrong = query();
    wrong.filter = Some(Filter(json!({"tenant_id":"b"})));
    assert!(db.text_hybrid_search_scoped("docs", wrong, &scope).is_err());
    let result = db
        .text_hybrid_search_with_cancellation_scoped(
            "docs",
            query(),
            &scope,
            &AtomicBool::new(true),
        )
        .unwrap();
    assert!(result.degraded && result.hits.is_empty());
}

#[test]
fn bm25_only_accepts_omitted_vector_and_preserves_raw_scores() {
    let directory = TempDir::new().unwrap();
    let db = Db::open(directory.path()).unwrap();
    db.create_collection(serde_json::from_value(json!({"name":"docs","vector_dim":2})).unwrap())
        .unwrap();
    db.upsert(
        "docs",
        vec![
            point("a", "refund refund policy", "a"),
            point("b", "policy", "a"),
        ],
    )
    .unwrap();
    let query: TextHybridSearchRequest =
        serde_json::from_value(json!({"query":"refund policy","text_field":"text","k":5})).unwrap();
    let response = db
        .text_hybrid_search_scoped("docs", query, &TenantScope::system())
        .unwrap();
    let collection = db.get_coll("docs").unwrap();
    let collection = collection.read();
    let expected = collection
        .sparse_index
        .text
        .search("text", "refund policy", None, 5, &|_| true, &|| false)
        .ranked;
    assert_eq!(
        response
            .hits
            .iter()
            .map(|h| (&h.id, h.score))
            .collect::<Vec<_>>(),
        expected
            .iter()
            .map(|h| (&h.id, h.score))
            .collect::<Vec<_>>()
    );
}

/// One request whose own budget runs out must not cancel anything else: later
/// text searches, other collections, and mutations that share the database's
/// build-cancellation flag keep working.
#[test]
fn exhausted_text_budget_stays_scoped_to_its_own_request() {
    let directory = TempDir::new().unwrap();
    let db = Db::open(directory.path()).unwrap();
    for name in ["docs", "other"] {
        db.create_collection(serde_json::from_value(json!({"name":name,"vector_dim":2})).unwrap())
            .unwrap();
        db.upsert(
            name,
            vec![point("a", "refund policy", "a"), point("b", "refund", "b")],
        )
        .unwrap();
    }
    let mut exhausted = query();
    exhausted.budget_ms = Some(0);
    let starved = db
        .text_hybrid_search_scoped("docs", exhausted, &TenantScope::system())
        .unwrap();
    assert!(starved.degraded);

    for name in ["docs", "other"] {
        let found = db
            .text_hybrid_search_scoped(name, query(), &TenantScope::system())
            .unwrap();
        assert!(
            !found.degraded,
            "{name} stayed degraded after another request's budget ran out"
        );
        assert_eq!(found.hits.len(), 2, "{name}");
    }
    let removed = db
        .delete_by_filter("docs", &Filter(json!({"tenant_id":"b"})))
        .unwrap();
    assert_eq!(removed, 1);
}

#[test]
fn text_only_collection_seals_searches_deletes_and_recovers() {
    let root = TempDir::new().unwrap();
    let text_query = |k| TextHybridSearchRequest {
        vector: Vec::new(),
        k,
        ..query()
    };
    let point = |i: usize| -> Point {
        serde_json::from_value(json!({
            "id": format!("c{i}"),
            "vector": [],
            "payload": {"text": format!("refund policy number {i}"), "kb": if i.is_multiple_of(2) {"a"} else {"b"}}
        }))
        .unwrap()
    };
    // Above the HNSW threshold, so sealing and background builds are exercised.
    let total = 12_000;
    {
        let db = Db::open(root.path()).unwrap();
        db.create_collection(
            serde_json::from_value(json!({"name":"chunks","vector_dim":0})).unwrap(),
        )
        .unwrap();
        for start in (0..total).step_by(1000) {
            db.upsert("chunks", (start..start + 1000).map(point).collect())
                .unwrap();
        }
        assert_eq!(
            db.text_hybrid_search_scoped("chunks", text_query(5), &TenantScope::system())
                .unwrap()
                .hits
                .len(),
            5
        );
        db.compact_collection("chunks").unwrap();
        assert_eq!(db.count("chunks", None).unwrap().count, total);
        let removed = db
            .delete_by_filter("chunks", &Filter(json!({"kb":"b"})))
            .unwrap();
        assert_eq!(removed, total / 2);
        db.upsert("chunks", vec![point(1)]).unwrap();
        db.compact_collection("chunks").unwrap();
        db.flush_wals().unwrap();
    }
    let db = Db::open(root.path()).unwrap();
    assert_eq!(db.count("chunks", None).unwrap().count, total / 2 + 1);
    let found = db
        .text_hybrid_search_scoped("chunks", text_query(100), &TenantScope::system())
        .unwrap();
    assert_eq!(found.hits.len(), 100);
    assert!(!found.degraded);
    let mut filtered = text_query(10);
    filtered.filter = Some(Filter(json!({"kb":"b"})));
    let only_b = db
        .text_hybrid_search_scoped("chunks", filtered, &TenantScope::system())
        .unwrap();
    assert_eq!(
        only_b
            .hits
            .iter()
            .map(|hit| hit.id.as_str())
            .collect::<Vec<_>>(),
        ["c1"]
    );
    assert_eq!(db.get_points("chunks", &["c2".into()]).unwrap().len(), 1);
    // Dense search and dense vectors are refused, not silently answered.
    let dense: crate::SearchRequest = serde_json::from_value(json!({"vector":[], "k":3})).unwrap();
    assert!(matches!(
        db.search("chunks", dense),
        Err(GaussError::InvalidRequest(_))
    ));
    let with_vector: Point =
        serde_json::from_value(json!({"id":"v","vector":[1.0],"payload":{}})).unwrap();
    assert!(db.upsert("chunks", vec![with_vector]).is_err());
    for config in [
        json!({"name":"bad1","vector_dim":0,"hnsw_m":16}),
        json!({"name":"bad2","vector_dim":0,"quantization":"sq8"}),
        json!({"name":"bad3","vector_dim":0,"recall_sla":0.95}),
        json!({"name":"bad4","vector_dim":0,"named_vector_dims":{"x":2}}),
    ] {
        assert!(
            db.create_collection(serde_json::from_value(config.clone()).unwrap())
                .is_err(),
            "{config}"
        );
    }
}

#[test]
fn english_analyzer_matches_inflections_and_survives_recovery() {
    let root = TempDir::new().unwrap();
    let search = |db: &Db, collection: &str, text: &str| -> Vec<String> {
        db.text_hybrid_search_scoped(
            collection,
            TextHybridSearchRequest {
                vector: Vec::new(),
                query: text.into(),
                k: 10,
                ..query()
            },
            &TenantScope::system(),
        )
        .unwrap()
        .hits
        .into_iter()
        .map(|hit| hit.id)
        .collect()
    };
    {
        let db = Db::open(root.path()).unwrap();
        for (name, analyzer) in [("plain", "standard"), ("stemmed", "english")] {
            db.create_collection(
                serde_json::from_value(
                    json!({"name":name,"vector_dim":0,"text_analyzer":analyzer}),
                )
                .unwrap(),
            )
            .unwrap();
            db.upsert(
                name,
                vec![
                    serde_json::from_value(json!({"id":"a","vector":[],"payload":{"text":"Our refund policies for running shoes"}})).unwrap(),
                    serde_json::from_value(json!({"id":"b","vector":[],"payload":{"text":"The café menu"}})).unwrap(),
                ],
            )
            .unwrap();
        }
        assert!(search(&db, "plain", "refunded policy run").is_empty());
        assert_eq!(search(&db, "stemmed", "refunded policy run"), ["a"]);
        assert_eq!(search(&db, "stemmed", "cafe"), ["b"]);
        // Stop words alone match nothing; "our" is not a Lucene stop word.
        assert!(search(&db, "stemmed", "the for").is_empty());
        assert_eq!(search(&db, "stemmed", "the for our"), ["a"]);
        db.compact_collection("stemmed").unwrap();
    }
    let db = Db::open(root.path()).unwrap();
    assert_eq!(search(&db, "stemmed", "refunds policies"), ["a"]);
    assert!(search(&db, "plain", "refunds").is_empty());
    let config = db
        .list_collections()
        .into_iter()
        .find(|config| config.name == "stemmed")
        .unwrap();
    assert_eq!(config.text_analyzer, crate::model::TextAnalyzer::English);
    assert!(
        serde_json::from_value::<crate::model::CollectionConfig>(
            json!({"name":"bad","vector_dim":2,"text_analyzer":"klingon"})
        )
        .is_err()
    );
}
