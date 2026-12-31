//! One test per process: the encryption keyring is process-wide.
use std::{collections::HashMap, fs, path::Path, thread, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chirondb_core::{
    CollectionConfig, Db, DistanceMetric, Point,
    encryption::{Keyring, install_process_keyring, rewrap_tree_resumable, verify_file},
    storage_layout,
};
use serde_json::json;

const POINTS: usize = 10_050;

fn vector(i: usize) -> Vec<f32> {
    let x = i as f32 * 0.618;
    vec![x.sin(), x.cos(), (i as f32 * 0.37).sin(), 0.1]
}

fn wait_for_graph(db: &Db) {
    for _ in 0..12_000 {
        let status = db.index_status("docs").unwrap();
        if !status.build_in_flight && status.indexed_points == POINTS {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("the live graph was not built");
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn an_encrypted_collection_never_writes_a_plain_graph() {
    let temp = tempfile::tempdir().unwrap();
    let keyring_path = temp.path().join("keyring.json");
    let key = STANDARD.encode([17_u8; 32]);
    let keyring =
        json!({"version": 1, "active_key_id": "k", "keys": [{"id": "k", "key_base64": key}]});
    fs::write(&keyring_path, keyring.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&keyring_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let data = temp.path().join("data");
    storage_layout::initialize_empty(&data).unwrap();
    install_process_keyring(Keyring::load(&keyring_path).unwrap(), true).unwrap();

    let db = Db::open(&data).unwrap();
    let config: CollectionConfig = serde_json::from_value(json!({
        "name": "docs", "vector_dim": 4, "metric": DistanceMetric::L2, "streamer_max_bytes": 0
    }))
    .unwrap();
    db.create_collection(config).unwrap();
    let points = (0..POINTS).map(|i| Point {
        id: format!("private-name-{i}"),
        vector: vector(i),
        vectors: HashMap::new(),
        sparse_vector: None,
        payload: json!(null),
    });
    db.upsert("docs", points.collect()).unwrap();
    wait_for_graph(&db);
    db.save_live_graphs();
    let files = find(&data, "graph.gdx");
    assert_eq!(files.len(), 1, "{files:?}");
    let bytes = fs::read(&files[0]).unwrap();
    verify_file(&Keyring::load(&keyring_path).unwrap(), &files[0]).unwrap();
    assert!(!contains(&bytes, b"private-name-"));
    let coordinates: Vec<u8> = vector(5).iter().flat_map(|v| v.to_le_bytes()).collect();
    assert!(!contains(&bytes, &coordinates));

    drop(db);
    let db = Db::open(&data).unwrap();
    wait_for_graph(&db);
    drop(db);

    // Any damage costs a build; it must not keep the database closed.
    let mut flipped = bytes.clone();
    flipped[bytes.len() / 2] ^= 1;
    for damaged in [
        flipped,
        bytes[..bytes.len() / 3].to_vec(),
        b"plain".to_vec(),
    ] {
        fs::create_dir_all(files[0].parent().unwrap()).unwrap();
        fs::write(&files[0], damaged).unwrap();
        let db = Db::open(&data).unwrap();
        wait_for_graph(&db);
    }

    // A killed encryption migration compares the old generation byte by byte
    // when it resumes, so an open meanwhile must leave its plain graph alone.
    let old = data.join("generations/gen-old/collections/docs/live-graph/graph.gdx");
    fs::create_dir_all(old.parent().unwrap()).unwrap();
    fs::write(&old, b"plain").unwrap();
    let journal = data.join(".generation-migration.json");
    let pending = json!({
        "schema_version": 1, "operation": "encryption_migration",
        "generation": "gen-new", "phase": "current_switched",
    });
    fs::write(&journal, pending.to_string()).unwrap();
    assert!(Db::open(&data).is_err());
    assert!(old.exists());
    fs::remove_file(&journal).unwrap();
    fs::remove_dir_all(data.join("generations/gen-old")).unwrap();

    // Changing the key drops a damaged graph too.
    fs::create_dir_all(files[0].parent().unwrap()).unwrap();
    fs::write(&files[0], &bytes[..bytes.len() / 3]).unwrap();
    let both = json!({"version": 1, "active_key_id": "j", "keys": [
        {"id": "k", "key_base64": key},
        {"id": "j", "key_base64": STANDARD.encode([23_u8; 32])},
    ]});
    fs::write(&keyring_path, both.to_string()).unwrap();
    let both = Keyring::load(&keyring_path).unwrap();
    let journal = data.join(".key-rotation.json");
    fs::write(&journal, b"{}").unwrap();
    assert!(rewrap_tree_resumable(&both, &data).is_err());
    assert!(files[0].exists(), "a pending rotation counts every file");
    fs::remove_file(&journal).unwrap();
    rewrap_tree_resumable(&both, &data).unwrap();
    assert!(!files[0].exists());
}

fn find(root: &Path, name: &str) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(find(&path, name));
        } else if path.file_name().is_some_and(|file| file == name) {
            found.push(path);
        }
    }
    found
}
