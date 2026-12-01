//! Delete-by-filter candidate selection: an equality on an indexed
//! payload field must start from that field's postings, so a filter that
//! matches nothing costs the same at 5k and 50k points.
use super::*;

fn point(index: usize) -> Point {
    Point {
        id: format!("p{index}"),
        vector: vec![index as f32, 1.0],
        vectors: HashMap::new(),
        sparse_vector: None,
        payload: json!({
            "doc": format!("doc-{}", index / 10),
            "tenant": "t1",
            "kind": index % 3,
            "body": if index.is_multiple_of(2) { "alpha beta" } else { "beta gamma" },
        }),
    }
}

fn load(db: &Db, from: usize, to: usize) {
    for start in (from..to).step_by(1_000) {
        db.upsert(
            "docs",
            (start..(start + 1_000).min(to)).map(point).collect(),
        )
        .unwrap();
    }
}

fn p50_micros(db: &Db, filter: &Filter, samples: usize) -> u128 {
    let mut timings = (0..samples)
        .map(|_| {
            let started = Instant::now();
            assert_eq!(db.delete_by_filter("docs", filter).unwrap(), 0);
            started.elapsed().as_micros()
        })
        .collect::<Vec<_>>();
    timings.sort_unstable();
    timings[timings.len() / 2]
}

/// Prints delete-by-filter p50 for non-matching filters as the collection
/// grows. Run with `--ignored --nocapture` in release mode.
#[test]
#[ignore = "timing report; run explicitly"]
fn delete_by_filter_miss_latency_report() {
    let temp = TempDir::new().unwrap();
    let db = Db::open(temp.path()).unwrap();
    db.create_collection(ls_vec_config("docs")).unwrap();
    let filters = [
        ("doc", Filter(json!({"doc": "missing"}))),
        (
            "tenant+doc",
            Filter(json!({"tenant": "t1", "doc": "missing"})),
        ),
        ("kind+doc", Filter(json!({"kind": 1, "doc": "missing"}))),
    ];
    let mut loaded = 0;
    for target in [5_000, 25_000, 50_000] {
        load(&db, loaded, target);
        loaded = target;
        report(&db, target, "mutable", &filters);
    }
    db.compact_collection("docs").unwrap();
    report(&db, loaded, "sealed", &filters);
}

fn report(db: &Db, points: usize, tier: &str, filters: &[(&str, Filter)]) {
    for (label, filter) in filters {
        let candidates = {
            let coll = db.get_coll("docs").unwrap();
            let collection = coll.read();
            let visibility = collection.overlay_read_state();
            let mut timings = (0..200)
                .map(|_| {
                    let started = Instant::now();
                    let set = collection.payload_candidates(&visibility, Some(filter));
                    assert_eq!(set.map(|set| set.len()), Some(0));
                    started.elapsed().as_micros()
                })
                .collect::<Vec<_>>();
            timings.sort_unstable();
            timings[timings.len() / 2]
        };
        println!(
            "points={points} tier={tier} filter={label} delete_p50_us={} candidates_p50_us={candidates}",
            p50_micros(db, filter, 200)
        );
    }
}

/// The candidate set must equal a full scan for every mix of indexed
/// conditions, whichever condition the selection starts from.
#[test]
fn payload_candidates_match_full_scan_for_mixed_filters() {
    let temp = TempDir::new().unwrap();
    let db = Db::open(temp.path()).unwrap();
    db.create_collection(ls_vec_config("docs")).unwrap();
    load(&db, 0, 3_000);
    let filters = [
        json!({"doc": "doc-7"}),
        json!({"doc": "missing"}),
        json!({"tenant": "t1", "doc": "doc-7"}),
        json!({"doc": "doc-7", "tenant": "t1"}),
        json!({"tenant": "t1", "kind": 2}),
        json!({"tenant": "t1", "kind": {"in": [0, 2]}, "doc": {"in": ["doc-3", "doc-4"]}}),
        json!({"kind": {"gte": 1}, "doc": "doc-12"}),
        json!({"kind": {"gte": 1, "lt": 2}, "tenant": "t1"}),
        json!({"body": {"text": "alpha"}, "kind": 0}),
        json!({"body": {"text": "beta gamma"}, "tenant": "t1", "doc": "doc-5"}),
        json!({"tenant": "other", "kind": 1}),
        json!({"tenant": "t1", "kind": 1, "doc": "doc-9", "body": {"text": "gamma"}}),
    ];
    let coll = db.get_coll("docs").unwrap();
    let collection = coll.read();
    let visibility = collection.overlay_read_state();
    for filter in filters {
        let filter = Filter(filter);
        let expected = collection
            .iter_live_in_read_state(&visibility)
            .map(Result::unwrap)
            .filter(|point| filter.matches(&point.payload))
            .map(|point| point.id.clone())
            .collect::<HashSet<_>>();
        let candidates = collection
            .payload_candidates(&visibility, Some(&filter))
            .expect("indexed filter");
        let selected = collection
            .iter_payload_candidates(&visibility, &candidates)
            .map(Result::unwrap)
            .filter(|point| filter.matches(&point.payload))
            .map(|point| point.id.clone())
            .collect::<HashSet<_>>();
        assert_eq!(selected, expected, "{:?}", filter.0);
        // Indexed predicates are exact, so the candidates are the result.
        assert_eq!(candidates.len(), expected.len(), "{:?}", filter.0);
    }
}
