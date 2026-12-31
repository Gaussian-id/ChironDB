//! The saved live graph across a restart: loaded when it helps, ignored when
//! it does not, and never part of the data.
use super::*;

const POINTS: usize = 10_050;

fn vector(seed: usize) -> Vec<f32> {
    let angle = seed as f32 * 0.618;
    vec![angle.sin(), angle.cos(), (seed as f32 * 0.37).sin(), 0.1]
}

fn point(id: usize, seed: usize) -> Point {
    Point {
        id: format!("p{id}"),
        vector: vector(seed),
        vectors: HashMap::new(),
        sparse_vector: None,
        payload: serde_json::Value::Null,
    }
}

/// Opens, waits for the graph and returns its node and indexed counts.
fn open(path: &Path) -> (Db, usize, usize) {
    let db = Db::open(path).unwrap();
    let (nodes, indexed) = graph_ready(&db);
    (db, nodes, indexed)
}

fn graph_ready(db: &Db) -> (usize, usize) {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let coll = db.get_coll("docs").unwrap();
        let collection = coll.read();
        if let Some(graph) = &collection.streamer.hnsw
            && !collection.index_build_in_flight
        {
            return (graph.cells(), graph.indexed_points());
        }
        drop(collection);
        assert!(Instant::now() < deadline, "no live graph");
        thread::sleep(Duration::from_millis(5));
    }
}

/// In small writes: all tests of the process share one memory pool for them.
fn upsert_all(db: &Db, seed_offset: usize) {
    for first in (0..POINTS).step_by(1_000) {
        let ids = first..POINTS.min(first + 1_000);
        db.upsert("docs", ids.map(|i| point(i, i + seed_offset)).collect())
            .unwrap();
    }
}

fn saved_database(path: &Path) -> Db {
    let db = Db::open(path).unwrap();
    let mut config = ls_vec_config("docs");
    config.vector_dim = 4;
    config.metric = DistanceMetric::Cosine;
    db.create_collection(config).unwrap();
    upsert_all(&db, 0);
    assert_eq!(graph_ready(&db), (POINTS, POINTS));
    db.save_live_graphs();
    assert!(graph_file(path).exists());
    db
}

fn graph_file(root: &Path) -> PathBuf {
    root.join("collections/docs/live-graph/graph.gdx")
}

fn nearest(db: &Db, seed: usize) -> String {
    let coll = db.get_coll("docs").unwrap();
    let coll = coll.read();
    let graph = coll.streamer.hnsw.as_ref().unwrap();
    let ids = graph.candidate_ids_with_ef(&vector(seed), 1, Some(64));
    ids[0].clone()
}

/// A build may outlive a seal that fails: it then installs into a streamer
/// that got its generation back, and must see every change since its snapshot.
#[test]
fn a_failed_seal_keeps_the_changes_a_running_build_must_index() {
    let temp = TempDir::new().unwrap();
    let db = Db::open(temp.path()).unwrap();
    db.create_collection(ls_vec_config("docs")).unwrap();
    let upsert = |id: &str, x: f32| {
        db.upsert("docs", vec![ls_vec_point(id, x, "v")]).unwrap();
    };
    for id in ["before", "during", "deleted", "same"] {
        upsert(id, 1.0);
    }
    let coll = db.get_coll("docs").unwrap();
    coll.write().streamer.begin_build();
    let snapshot = coll.read().streamer.replace_seq();
    upsert("before", 2.0);
    let frozen = {
        let mut collection = coll.write();
        let end_lsn = collection.wal.len().unwrap();
        freeze_streamer_for_seal(&mut collection, end_lsn)
    };
    upsert("during", 2.0);
    db.delete("docs", &["deleted".to_string()]).unwrap();
    restore_failed_seal(Arc::clone(&coll), frozen);
    upsert("deleted", 2.0);

    let collection = coll.read();
    let changed = |id| collection.streamer.replaced_after(id, snapshot);
    assert!(changed("before") && changed("during") && changed("deleted"));
    assert!(!changed("same"));
}

/// The build that saw another generation dropped its graph. When the failed seal
/// brought the generation back before the hand-off, a new build must start.
#[test]
fn a_build_handed_over_after_a_failed_seal_starts_again() {
    let temp = TempDir::new().unwrap();
    let db = saved_database(temp.path());
    let coll = db.get_coll("docs").unwrap();
    {
        let mut collection = coll.write();
        collection.streamer.hnsw = None;
        collection.index_build_in_flight = true;
    }
    crate::db::restart_h2qg_build_for_current_streamer(
        Arc::clone(&coll),
        db.cascade.clone(),
        Arc::clone(&db._data_dir_lock),
        Arc::clone(&db.build_lifecycle),
    );
    assert_eq!(graph_ready(&db), (POINTS, POINTS));
    assert!(!coll.read().index_build_in_flight);
}

#[test]
fn restart_loads_the_saved_graph_and_indexes_only_what_changed() {
    let temp = TempDir::new().unwrap();
    let db = saved_database(temp.path());
    // After the save: 20 new points, one replaced, one deleted.
    db.upsert("docs", (POINTS..POINTS + 20).map(|i| point(i, i)).collect())
        .unwrap();
    db.upsert("docs", vec![point(7, 90_007)]).unwrap();
    db.delete("docs", &["p8".to_string()]).unwrap();
    drop(db);

    let (db, nodes, indexed) = open(temp.path());
    // A build from the live points would have no ghosts of p7 and p8.
    assert_eq!(nodes, POINTS + 21);
    assert_eq!(indexed, POINTS + 19);
    assert_eq!(nearest(&db, 90_007), "p7");
    assert_eq!(nearest(&db, POINTS + 3), format!("p{}", POINTS + 3));
    drop(db);

    // Loading it again gives the same answer; nothing is lost by reading it.
    assert_eq!(open(temp.path()).1, POINTS + 21);
}

/// Without it, every search after a restart scans all points until the last
/// newer point is indexed.
#[test]
fn searches_use_the_loaded_graph_while_newer_points_are_indexed() {
    let temp = TempDir::new().unwrap();
    let db = saved_database(temp.path());
    let all = POINTS + 1_000;
    db.upsert("docs", (POINTS..all).map(|i| point(i, i)).collect())
        .unwrap();
    db.upsert("docs", vec![point(7, 90_007)]).unwrap();
    drop(db);

    let db = Db::open(temp.path()).unwrap();
    let coll = db.get_coll("docs").unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let search = |seed: usize| {
        let mut request = ls_vec_search(0.0, 1);
        request.vector = vector(seed);
        db.search("docs", request).unwrap().hits[0].id.clone()
    };
    loop {
        assert!(Instant::now() < deadline, "no live graph");
        let collection = coll.read();
        let Some(graph) = &collection.streamer.hnsw else {
            drop(collection);
            thread::yield_now();
            continue;
        };
        assert!(collection.index_build_in_flight);
        assert_eq!(graph.indexed_points(), all, "searches scan all points");
        break;
    }
    // Old, new and replaced points are all found meanwhile and afterwards.
    let found = || [5, all - 1, 90_007].map(search);
    let expected = ["p5".to_string(), format!("p{}", all - 1), "p7".to_string()];
    assert_eq!(found(), expected);
    assert_eq!(graph_ready(&db), (all + 1, all));
    assert_eq!(found(), expected);
}

#[test]
fn an_unusable_saved_graph_only_costs_a_build() {
    let temp = TempDir::new().unwrap();
    drop(saved_database(temp.path()));
    let mut bytes = fs::read(graph_file(temp.path())).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(graph_file(temp.path()), bytes).unwrap();
    let (db, nodes, indexed) = open(temp.path());
    assert_eq!((nodes, indexed), (POINTS, POINTS));
    assert_eq!(nearest(&db, 5), "p5");
}

#[test]
fn a_saved_graph_that_is_mostly_ghosts_is_not_loaded() {
    let temp = TempDir::new().unwrap();
    let db = saved_database(temp.path());
    let old = fs::read(graph_file(temp.path())).unwrap();
    upsert_all(&db, 200_000);
    drop(db);
    fs::write(graph_file(temp.path()), old).unwrap();
    assert_eq!(open(temp.path()).1, POINTS);
}

#[test]
fn snapshots_and_dropped_collections_leave_no_saved_graph() {
    let temp = TempDir::new().unwrap();
    let data = temp.path().join("data");
    let db = saved_database(&data);
    let snapshot = temp.path().join("snapshot");
    db.snapshot(&snapshot).unwrap();
    assert!(!graph_file(&snapshot).parent().unwrap().exists());
    db.restore(&snapshot).unwrap();
    assert!(!graph_file(&data).exists());
    graph_ready(&db);
    db.save_live_graphs();
    assert!(graph_file(&data).exists());
    db.delete_collection("docs").unwrap();
    assert!(!data.join("collections/docs").exists());
}

#[test]
fn a_write_during_a_save_is_found_after_a_restart() {
    let temp = TempDir::new().unwrap();
    let db = saved_database(temp.path());
    // A quarter more points makes the next save due.
    let quarter = POINTS + POINTS / 4 + 1;
    db.upsert("docs", (POINTS..quarter).map(|i| point(i, i)).collect())
        .unwrap();
    let before = fs::metadata(graph_file(temp.path())).unwrap().len();
    let writing = std::sync::atomic::AtomicBool::new(true);
    let written = thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut next = 0;
            while writing.load(Ordering::Acquire) {
                // One new point and one replaced point per write.
                db.upsert(
                    "docs",
                    vec![
                        point(quarter + next, quarter + next),
                        point(next, 500_000 + next),
                    ],
                )
                .unwrap();
                next += 1;
            }
            next
        });
        db.save_live_graphs();
        writing.store(false, Ordering::Release);
        writer.join().unwrap()
    });
    assert!(fs::metadata(graph_file(temp.path())).unwrap().len() > before);
    assert!(written > 0, "no write arrived during the save");
    drop(db);

    let (db, _, indexed) = open(temp.path());
    assert_eq!(indexed, quarter + written);
    for next in 0..written {
        assert_eq!(nearest(&db, 500_000 + next), format!("p{next}"));
        let new = quarter + next;
        assert_eq!(nearest(&db, new), format!("p{new}"));
    }
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_full_disk_during_a_save_changes_nothing() {
    let temp = TempDir::new().unwrap();
    let db = saved_database(temp.path());
    let before = fs::read(graph_file(temp.path())).unwrap();
    let more = POINTS + POINTS / 4 + 1;
    db.upsert("docs", (POINTS..more).map(|i| point(i, i)).collect())
        .unwrap();
    {
        let _full =
            crate::failpoint::test_env("error:atomic.before_temp_sync", temp.path(), temp.path());
        db.save_live_graphs();
    }
    assert_eq!(fs::read(graph_file(temp.path())).unwrap(), before);
    let directory = graph_file(temp.path()).parent().unwrap().to_path_buf();
    assert_eq!(
        fs::read_dir(&directory).unwrap().count(),
        1,
        "leftover file"
    );
    // The full disk is left alone for a while; the database still works.
    db.save_live_graphs();
    assert_eq!(fs::read(graph_file(temp.path())).unwrap(), before);
    db.upsert("docs", vec![point(more, more)]).unwrap();
    assert_eq!(nearest(&db, more), format!("p{more}"));
    drop(db);
    // The next start still uses the older file and indexes what is newer.
    assert_eq!(open(temp.path()).2, more + 1);
}
