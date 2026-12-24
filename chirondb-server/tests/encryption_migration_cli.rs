#![cfg(feature = "fault-injection")]

use std::{path::Path, process::Command};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chirondb::{Db, storage_layout};

fn migrate(data: &Path, keyring: &Path, failpoint: Option<&str>) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_chironctl"));
    command
        .args(["security", "migrate-encryption", "--data-dir"])
        .arg(data)
        .arg("--keyring")
        .arg(keyring);
    if let Some(failpoint) = failpoint {
        command.env("CHIRONDB_FAILPOINT", format!("exit:{failpoint}"));
    }
    command.output().unwrap()
}

#[test]
fn a_killed_encryption_migration_finishes_when_the_command_runs_again() {
    let boundaries = [
        "migration.after_copy_journal",
        "migration.after_copy",
        "migration.after_encrypted_sync",
        "migration.after_generation_publish",
        "migration.before_current_switch",
        "migration.after_current_switch",
        "migration.after_journal_retired",
        "migration.after_journal_publish",
        "migration.before_journal_delete",
        "migration.before_finish",
    ];
    for (boundary, generation) in boundaries.iter().flat_map(|b| [(*b, true), (*b, false)]) {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        if generation {
            storage_layout::initialize_empty(&data).unwrap();
        }
        let db = Db::open(&data).unwrap();
        for sql in [
            "CREATE TABLE documents (id BIGINT PRIMARY KEY)",
            "INSERT INTO documents (id) VALUES (1)",
        ] {
            db.execute_sql(
                serde_json::from_value(serde_json::json!({"statements": [{"sql": sql}]})).unwrap(),
            )
            .unwrap();
        }
        drop(db);
        let keyring = temp.path().join("keyring.json");
        std::fs::write(
            &keyring,
            serde_json::json!({
                "version": 1,
                "active_key_id": "key-new1",
                "keys": [{"id": "key-new1", "key_base64": STANDARD.encode([7_u8; 32])}],
            })
            .to_string(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let killed = migrate(&data, &keyring, Some(boundary));
        assert_eq!(
            killed.status.code(),
            Some(86),
            "{boundary} generation={generation}"
        );
        let resumed = migrate(&data, &keyring, None);
        assert!(
            resumed.status.success(),
            "{boundary} generation={generation}: {}",
            String::from_utf8_lossy(&resumed.stderr)
        );
        assert!(
            !data.join(".generation-migration.json").exists(),
            "{boundary} generation={generation}"
        );
        assert!(
            data.join("transactions/journal").is_dir(),
            "{boundary} generation={generation}"
        );
    }
}
