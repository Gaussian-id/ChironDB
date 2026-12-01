use super::*;
use crate::tenant::TenantScope;
use std::ops::Range;

type Model = BTreeMap<Series, BTreeMap<i64, SensorValue>>;

fn opens() -> usize {
    SEGMENT_OPENS.with(|opens| opens.replace(0))
}

fn series(asset: usize) -> Series {
    Series::new("fleet", format!("a{asset:04}"), "value")
}

fn value(asset: usize, time: i64) -> SensorValue {
    SensorValue::Float(asset as f64 * 1e7 + time as f64)
}

// Seal `times` for every asset as one run, mirroring it in the model.
fn seal(state: &mut TemporalState, model: &mut Model, assets: usize, times: Range<i64>) {
    let mut rows = Rows::new();
    for asset in 0..assets {
        let points: BTreeMap<_, _> = times.clone().map(|t| (t, value(asset, t))).collect();
        model.entry(series(asset)).or_default().extend(&points);
        rows.insert(series(asset), points);
    }
    state.apply((rows, MetadataCharge::default()));
    state.flush().unwrap();
}

fn expect(model: &Model, key: &Series, range: Option<(i64, i64, usize)>) -> Vec<Observation> {
    let points = model.get(key).cloned().unwrap_or_default();
    let points: Vec<_> = match range {
        Some((lo, hi, n)) => points.range(lo..hi).take(n).collect(),
        None => points.iter().last().into_iter().collect(),
    };
    points
        .into_iter()
        .map(|(&time, &value)| Observation { time, value })
        .collect()
}

fn assert_exact(state: &TemporalState, model: &Model, assets: usize) {
    for asset in [0, assets / 2, assets - 1, assets] {
        let key = series(asset);
        for range in [None, Some((150, 250, 100)), Some((-5, 5000, 4096))] {
            assert_eq!(
                state.read(&key, range).unwrap(),
                expect(model, &key, range),
                "{key:?} {range:?}"
            );
        }
    }
}

#[test]
fn warm_latest_and_history_open_no_segments() {
    let mut observed = Vec::new();
    for assets in [10, 100] {
        let root = tempfile::tempdir().unwrap();
        let mut state = TemporalState::empty(root.path());
        state.enabled = true;
        let mut model = Model::new();
        // Four sealed runs of 250 values per asset: 1,000 values per series.
        for run in 0..4 {
            seal(&mut state, &mut model, assets, run * 250..(run + 1) * 250);
        }
        assert_eq!(state.runs.len(), 4);
        let key = series(assets / 2);
        state.read(&key, None).unwrap();
        state.read(&key, Some((400, 600, 100))).unwrap();
        opens();
        let latest = state.read(&key, None).unwrap();
        let latest_opens = opens();
        let history = state.read(&key, Some((400, 600, 100))).unwrap();
        let history_opens = opens();
        assert_eq!(latest, expect(&model, &key, None));
        assert_eq!(history, expect(&model, &key, Some((400, 600, 100))));
        assert_eq!(history.len(), 100);
        observed.push((assets * 1000, latest_opens, history_opens));
    }
    // (stored values, opens per warm LATEST, opens per warm 100-point HISTORY)
    eprintln!("segment opens per warm query: {observed:?}");
    assert_eq!(observed, [(10_000, 0, 0), (100_000, 0, 0)]);
}

#[test]
fn cached_indexes_follow_seal_compaction_and_reopen() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("docs");
    fs::create_dir(&dir).unwrap();
    let mut state = TemporalState::empty(&dir);
    state.enabled = true;
    let config = serde_json::from_value(serde_json::json!({"name":"docs","vector_dim":2})).unwrap();
    let mut cp = CollectionCheckpoint::new(&config, 1, 0, 0, None).unwrap();
    cp.temporal_runs = state.checkpoint().unwrap();
    cp.temporal_wal_lsn = Some(0);
    write_checkpoint(&dir, &cp).unwrap();
    let mut model = Model::new();
    let assets = 8;
    for round in 0..6_i64 {
        // Overlapping duplicates exercise generation merging across runs.
        seal(
            &mut state,
            &mut model,
            assets,
            round * 100..round * 100 + 150,
        );
        assert_exact(&state, &model, assets);
        let runs = state.runs.len();
        let mut cp = CollectionCheckpoint::new(&config, 1, 0, 0, None).unwrap();
        cp.temporal_runs = state.checkpoint().unwrap();
        cp.temporal_wal_lsn = Some(0);
        write_checkpoint(&dir, &cp).unwrap();
        assert!(state.runs.len() <= runs, "compaction ran");
        assert_exact(&state, &model, assets);
        opens();
        let reopened = TemporalState::load(&dir, cp.temporal_runs).unwrap();
        assert_eq!(opens(), reopened.runs.len(), "reopen parses each run once");
        assert_exact(&reopened, &model, assets);
        assert_eq!(opens(), 0);
        state = reopened;
    }
}

#[test]
fn readers_concurrent_with_seal_compaction_and_restore_stay_exact() {
    let root = tempfile::tempdir().unwrap();
    let db = Arc::new(Db::open(root.path().join("db")).unwrap());
    db.create_collection(
        serde_json::from_value(serde_json::json!({"name":"fleet","vector_dim":2})).unwrap(),
    )
    .unwrap();
    let scope = TenantScope::untenanted("cache-test");
    let access = TemporalAccess::Scoped(&scope);
    let append = |times: Range<i64>| {
        let samples = times
            .flat_map(|t| (0..4).map(move |a| (a, t)))
            .map(|(a, t)| TemporalSample::new(format!("a{a:04}"), "value", t, value(a, t)))
            .collect();
        db.append_temporal_batch("fleet", access, samples).unwrap();
    };
    append(0..200);
    db.compact_collection("fleet").unwrap();
    let committed = Arc::new(std::sync::atomic::AtomicI64::new(200));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|a| {
            let (db, committed, stop) = (db.clone(), committed.clone(), stop.clone());
            std::thread::spawn(move || {
                let scope = TenantScope::untenanted("cache-test");
                let access = TemporalAccess::Scoped(&scope);
                let asset = format!("a{a:04}");
                let mut reads = 0;
                while !stop.load(std::sync::atomic::Ordering::Acquire) || reads == 0 {
                    let floor = committed.load(std::sync::atomic::Ordering::Acquire);
                    let latest = db
                        .latest_temporal("fleet", access, &asset, "value")
                        .unwrap()
                        .unwrap();
                    assert!(latest.time >= floor - 1);
                    assert_eq!(latest.value, value(a, latest.time));
                    let lo = (floor - 150).max(0);
                    let history = db
                        .scan_temporal("fleet", access, &asset, "value", lo..lo + 100, 100)
                        .unwrap();
                    let want: Vec<_> = (lo..lo + 100)
                        .map(|time| Observation {
                            time,
                            value: value(a, time),
                        })
                        .collect();
                    assert_eq!(history, want);
                    reads += 1;
                }
                reads
            })
        })
        .collect();
    for step in 1..=12_i64 {
        append(step * 100 + 100..step * 100 + 200);
        committed.store(step * 100 + 200, std::sync::atomic::Ordering::Release);
        db.compact_collection("fleet").unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Release);
    for reader in readers {
        assert!(reader.join().unwrap() > 0);
    }
    let backup = root.path().join("backup");
    db.snapshot(&backup).unwrap();
    append(1400..1500);
    db.compact_collection("fleet").unwrap();
    let latest = |db: &Db| {
        db.latest_temporal("fleet", access, "a0003", "value")
            .unwrap()
            .unwrap()
            .time
    };
    assert_eq!(latest(&db), 1499);
    db.restore(&backup).unwrap();
    assert_eq!(
        latest(&db),
        1399,
        "restore drops runs sealed after the backup"
    );
    let history = db
        .scan_temporal("fleet", access, "a0003", "value", 1350..1500, 100)
        .unwrap();
    assert_eq!(history.len(), 50);
    assert_eq!(history.last().unwrap().time, 1399);
}
