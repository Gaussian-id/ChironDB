use std::fs;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chirondb_core::{
    Db, RelationalValue, SqlResult,
    encryption::{self, Keyring},
    storage_layout,
};
use serde_json::json;

fn keyring(path: &std::path::Path, active: &str) -> Keyring {
    fs::write(
        path,
        json!({
            "version": 1,
            "active_key_id": active,
            "keys": [
                {"id": "key-new1", "key_base64": STANDARD.encode([7_u8; 32])},
                {"id": "key-new2", "key_base64": STANDARD.encode([8_u8; 32])},
            ],
        })
        .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    Keyring::load(path).unwrap()
}

/// The old root stays as a rollback copy, with rows that are only in its WALs.
#[test]
fn data_from_before_generations_survives_its_first_encryption() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    let sql = |db: &Db, text: &str| {
        db.execute_sql(serde_json::from_value(json!({"statements": [{"sql": text}]})).unwrap())
            .unwrap()
    };
    {
        let db = Db::open(&data).unwrap();
        sql(&db, "CREATE TABLE documents (id BIGINT PRIMARY KEY)");
        sql(&db, "INSERT INTO documents (id) VALUES (1)");
        db.create_collection(
            serde_json::from_value(json!({"name": "docs", "vector_dim": 2, "metric": "l2"}))
                .unwrap(),
        )
        .unwrap();
        let point = json!({"id": "one", "vector": [1.0, 2.0], "payload": {}});
        db.upsert("docs", vec![serde_json::from_value(point).unwrap()])
            .unwrap();
    }
    assert!(!storage_layout::is_generation_layout(&data));

    // The same steps as `chironctl security migrate-encryption`.
    storage_layout::migrate_legacy(&data).unwrap();
    Db::open(&data)
        .unwrap()
        .prepare_encryption_migration()
        .unwrap();
    let path = temp.path().join("keyring.json");
    storage_layout::migrate_encryption(&data, &keyring(&path, "key-new1")).unwrap();
    encryption::rewrap_tree_resumable(&keyring(&path, "key-new2"), &data).unwrap();

    encryption::install_process_keyring(keyring(&path, "key-new2"), true).unwrap();
    let db = Db::open(&data).unwrap();
    let rows = sql(&db, "SELECT id FROM documents");
    let SqlResult::Rows { rows, .. } = &rows.results[0] else {
        panic!("expected rows")
    };
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0][0], RelationalValue::Integer(1)));
    assert_eq!(db.get_points("docs", &["one".into()]).unwrap().len(), 1);
}
