use super::*;
use crate::security::{
    Classification, IdentityAuthority, PrincipalRecord, ScopeGrant, SubjectAttributes,
};

#[test]
fn native_policy_revocation_cancels_buffered_results_and_receipts_through_reopen() {
    let (_old, _authority, identity, _state) = fixture();
    let root = tempfile::tempdir().unwrap();
    let mut principal = identity.principal().clone();
    principal.installation_actions.extend([
        Action::PolicyManage,
        Action::LabelsManage,
        Action::GrantsManage,
    ]);
    principal.delegation = principal.grants.clone();
    principal.delegation[0].actions.extend([
        Action::Search,
        Action::LabelsManage,
        Action::GrantsManage,
    ]);
    crate::storage_layout::initialize_empty(root.path()).unwrap();
    let key = IdentityAuthority::bootstrap(root.path(), principal).unwrap();
    let db = crate::Db::open(root.path()).unwrap();
    let actor = db
        .identity_authority()
        .unwrap()
        .authenticate(&key.secret)
        .unwrap();
    let request = |sql: &str, key: Option<&str>| SqlExecutionRequest {
        statements: vec![crate::SqlStatementRequest {
            sql: sql.into(),
            parameters: vec![],
        }],
        idempotency_key: key.map(str::to_owned),
        retry_id: None,
    };
    let inspect = |db: &crate::Db, actor: &AuthenticatedIdentity| {
        let output = db
            .relational_security_authorized(actor, "docs", 0, 8)
            .unwrap();
        let SqlResult::Rows { rows, .. } = &output.results[0] else {
            panic!()
        };
        let RelationalValue::Json(value) = &rows[0][0] else {
            panic!()
        };
        value.clone()
    };
    let mut creation = request(
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
        None,
    );
    creation.statements.push(crate::SqlStatementRequest {
        sql: "INSERT INTO docs VALUES(1,'before') RETURNING secret".into(),
        parameters: vec![],
    });
    let created = db
        .execute_sql_authorized_owned(&actor, creation, "test")
        .unwrap();
    let insert = request(
        "INSERT INTO docs VALUES(2,'before') RETURNING secret",
        Some("insert-authority"),
    );
    db.execute_sql_authorized(&actor, insert.clone(), "test")
        .unwrap();
    let queued = db
        .execute_sql_authorized_owned(&actor, request("SELECT secret FROM docs", None), "test")
        .unwrap();
    let creation_session = db.begin_sql_transaction_authorized(&actor, "test").unwrap();
    db.execute_sql_transaction_authorized(
        &actor,
        &creation_session.handle,
        request("CREATE TABLE child(id BIGINT PRIMARY KEY)", None),
        "test",
    )
    .unwrap();
    let private_row = db
        .execute_sql_transaction_authorized_owned(
            &actor,
            &creation_session.handle,
            request("INSERT INTO child VALUES(1) RETURNING id", None),
            "test",
        )
        .unwrap();
    assert!(serde_json::to_vec(&private_row).is_ok());
    db.commit_sql_transaction_authorized(&actor, &creation_session.handle, "test")
        .unwrap();
    assert!(
        serde_json::to_vec(&private_row).is_err(),
        "private new-table results expire at commit"
    );
    let session = db.begin_sql_transaction_authorized(&actor, "test").unwrap();
    db.execute_sql_transaction_authorized(
        &actor,
        &session.handle,
        request("SAVEPOINT before_data", None),
        "test",
    )
    .unwrap();
    let mut batch = request("SELECT secret FROM docs", None);
    for sql in ["ROLLBACK TO SAVEPOINT before_data", "SELECT id FROM child"] {
        batch.statements.push(crate::SqlStatementRequest {
            sql: sql.into(),
            parameters: vec![],
        });
    }
    let before_rollback = db
        .execute_sql_transaction_authorized_owned(&actor, &session.handle, batch, "test")
        .unwrap();
    let private_child = db
        .execute_sql_transaction_authorized_owned(
            &actor,
            &session.handle,
            request("SELECT id FROM child", None),
            "test",
        )
        .unwrap();
    let replay = db
        .execute_sql_authorized_owned(&actor, insert.clone(), "test")
        .unwrap();
    let metadata = inspect(&db, &actor);
    assert!(
        !metadata.to_string().contains("before"),
        "control plane never includes SQL values"
    );
    let mut policy: chirondb_types::RelationalRowPolicy =
        serde_json::from_value(metadata["policy"].clone()).unwrap();
    let expected = policy.revision;
    policy.revision += 1;
    let mut record: ResourceRecord =
        serde_json::from_value(metadata["rows"][0]["authority"].clone()).unwrap();
    record
        .properties
        .get_mut("/secret")
        .unwrap()
        .actions
        .remove(&PropertyAction::Read);
    record.revision = policy.revision;
    let delta = chirondb_types::relational::RelationalSecurityDelta {
        table: "docs".into(),
        incarnation: serde_json::from_value(metadata["incarnation"].clone()).unwrap(),
        expected_revision: expected,
        policy,
        records: vec![record],
    };
    db.change_relational_security_authorized(&actor, delta.clone())
        .unwrap()
        .consume(|_| Ok(()))
        .unwrap();
    assert!(
        serde_json::to_vec(&created).is_err(),
        "new table in CREATE+INSERT batch retains its epoch"
    );
    assert!(serde_json::to_vec(&queued).is_err());
    assert!(
        serde_json::to_vec(&before_rollback).is_err(),
        "all result sets retain their authority after savepoint rollback"
    );
    db.rollback_sql_transaction_authorized(&actor, &session.handle, "test")
        .unwrap();
    assert!(
        serde_json::to_vec(&private_child).is_err(),
        "private results expire at rollback"
    );
    assert!(replay.consume(|_| Ok(())).is_err());
    assert!(
        db.change_relational_security_authorized(&actor, delta)
            .is_err(),
        "stale revision cannot apply twice"
    );
    assert!(
        db.execute_sql_authorized(&actor, insert.clone(), "test")
            .is_err()
    );
    assert!(
        db.execute_sql_authorized(&actor, request("SELECT secret FROM docs", None), "test")
            .is_err()
    );
    db.execute_sql_authorized(
        &actor,
        request("SELECT id FROM docs WHERE secret='before'", None),
        "test",
    )
    .unwrap();
    db.execute_sql_authorized(
        &actor,
        request("UPDATE docs SET secret='after' WHERE id=1", None),
        "test",
    )
    .unwrap();
    drop(actor);
    drop(db);
    let db = crate::Db::open(root.path()).unwrap();
    let actor = db
        .identity_authority()
        .unwrap()
        .authenticate(&key.secret)
        .unwrap();
    assert!(db.execute_sql_authorized(&actor, insert, "test").is_err());
    assert!(
        db.execute_sql_authorized(&actor, request("SELECT secret FROM docs", None), "test")
            .is_err()
    );
    let queued = db
        .execute_sql_authorized_owned(&actor, request("SELECT id FROM docs", None), "test")
        .unwrap();
    let delete = request("DELETE FROM docs WHERE id=1", Some("delete-authority"));
    db.execute_sql_authorized(&actor, delete.clone(), "test")
        .unwrap();
    assert!(serde_json::to_vec(&queued).is_err());
    let result = db.execute_sql_authorized(&actor, delete, "test").unwrap();
    assert!(matches!(
        result.results[0],
        SqlResult::Mutation { affected_rows: 1 }
    ));
}

fn fixture() -> (
    tempfile::TempDir,
    Arc<IdentityAuthority>,
    AuthenticatedIdentity,
    RelationalState,
) {
    let root = tempfile::tempdir().unwrap();
    let key = IdentityAuthority::bootstrap(
        root.path(),
        PrincipalRecord {
            id: "alice".into(),
            tenant: "acme".into(),
            enabled: true,
            attributes: SubjectAttributes {
                department: "Security".into(),
                clearance: Classification::Restricted,
            },
            grants: vec![ScopeGrant {
                tenants: BTreeSet::from(["acme".into()]),
                collections: BTreeSet::from(["docs".into(), "child".into()]),
                actions: BTreeSet::from([
                    Action::Read,
                    Action::Create,
                    Action::Update,
                    Action::Delete,
                ]),
            }],
            installation_actions: BTreeSet::from([Action::IdentityManage, Action::Schema]),
            delegation: vec![],
        },
    )
    .unwrap();
    let authority = IdentityAuthority::open(root.path()).unwrap().unwrap();
    let identity = authority.authenticate(&key.secret).unwrap();
    std::fs::create_dir(root.path().join("segments")).unwrap();
    let state = RelationalState::empty(root.path().join("segments")).unwrap();
    (root, authority, identity, state)
}
fn run(
    state: &mut RelationalState,
    identity: &AuthenticatedIdentity,
    sql: &str,
) -> Result<Vec<SqlResult>> {
    run_batch(state, identity, "acme", &[sql])
}
fn run_batch(
    state: &mut RelationalState,
    identity: &AuthenticatedIdentity,
    tenant: &str,
    statements: &[&str],
) -> Result<Vec<SqlResult>> {
    let request = SqlExecutionRequest {
        statements: statements
            .iter()
            .map(|sql| crate::SqlStatementRequest {
                sql: (*sql).into(),
                parameters: vec![],
            })
            .collect(),
        idempotency_key: None,
        retry_id: None,
    };
    let prepared = prepare_execution(
        state.clone(),
        request,
        false,
        true,
        Some(tenant),
        Some(identity),
        false,
    )?;
    if !prepared.mutations.is_empty() {
        apply_batch(
            state,
            &RelationalBatch {
                sequence: state.sequence + 1,
                mutations: prepared.mutations,
            },
        )?;
    }
    Ok(prepared.results)
}
fn restrict(state: &mut RelationalState, actions: &[PropertyAction]) {
    let table = Arc::make_mut(state.tables.get_mut("docs").unwrap().unwrap());
    let mut versions = table.rows.get(&1).unwrap().unwrap().into_owned().unwrap();
    let mut record = (**versions.last().unwrap().security.as_ref().unwrap()).clone();
    record.properties.get_mut("/secret").unwrap().actions = actions.iter().copied().collect();
    versions.last_mut().unwrap().security = Some(Metadata::adopt(record).unwrap());
    table.rows.insert(1, versions).unwrap();
}
fn denied(state: &mut RelationalState, identity: &AuthenticatedIdentity, sql: &str) {
    let before = state.sequence;
    let result = run(state, identity, sql);
    assert!(
        matches!(result, Err(GaussError::Security(SecurityError::Forbidden))),
        "{sql}: {result:?}"
    );
    assert_eq!(state.sequence, before, "denial cannot publish a mutation");
}

#[test]
fn native_constraint_probes_require_query_authority_even_for_hidden_keys() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    run(&mut state, &identity, "INSERT INTO docs VALUES(1,'hidden')").unwrap();
    let edit = |state: &mut RelationalState, allow: bool| {
        let table = Arc::make_mut(state.tables.get_mut("docs").unwrap().unwrap());
        let mut versions = table.rows.get(&1).unwrap().unwrap().into_owned().unwrap();
        let mut record = (**versions.last().unwrap().security.as_ref().unwrap()).clone();
        record.labels.owner = "other-owner".into();
        record.grants = if allow {
            vec![crate::security::ObjectGrant {
                subject: Subject::Principal("alice".into()),
                effect: crate::security::Effect::Permit,
                actions: BTreeSet::from([Action::Search]),
                inherit: false,
            }]
        } else {
            vec![]
        };
        versions.last_mut().unwrap().security = Some(Metadata::adopt(record).unwrap());
        table.rows.insert(1, versions).unwrap();
    };
    edit(&mut state, false);
    for id in [1, 2] {
        denied(
            &mut state,
            &identity,
            &format!("INSERT INTO docs VALUES({id},'new')"),
        );
        denied(
            &mut state,
            &identity,
            &format!("INSERT INTO docs VALUES({id},'new') ON CONFLICT DO NOTHING"),
        );
    }
    edit(&mut state, true);
    run(&mut state, &identity, "INSERT INTO docs VALUES(2,'own')").unwrap();
    let result = run(&mut state, &identity, "SELECT id FROM docs").unwrap();
    let SqlResult::Rows { rows, .. } = &result[0] else {
        panic!()
    };
    assert_eq!(rows, &vec![vec![RelationalValue::Integer(2)]]);
    assert!(
        run(
            &mut state,
            &identity,
            "INSERT INTO docs VALUES(1,'collision')"
        )
        .is_err()
    );
    // Search exposes only explicitly queryable key membership, never a row
    // representation and never ON CONFLICT access to hidden contents.
    assert!(
        run(
            &mut state,
            &identity,
            "INSERT INTO docs VALUES(1,'collision') ON CONFLICT DO NOTHING"
        )
        .is_err()
    );
    edit(&mut state, false);
    denied(&mut state, &identity, "INSERT INTO docs VALUES(3,'new')");
}

#[test]
fn primary_key_range_walk_hides_rows_the_identity_cannot_read() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    let values = (1..=20)
        .map(|id| format!("({id},'s{id}')"))
        .collect::<Vec<_>>()
        .join(",");
    run(
        &mut state,
        &identity,
        &format!("INSERT INTO docs VALUES {values}"),
    )
    .unwrap();
    // Hand every even row id to another owner, with no grant to alice.
    let table = Arc::make_mut(state.tables.get_mut("docs").unwrap().unwrap());
    for row_id in (2..=20).step_by(2) {
        let mut versions = table
            .rows
            .get(&row_id)
            .unwrap()
            .unwrap()
            .into_owned()
            .unwrap();
        let mut record = (**versions.last().unwrap().security.as_ref().unwrap()).clone();
        record.labels.owner = "other-owner".into();
        versions.last_mut().unwrap().security = Some(Metadata::adopt(record).unwrap());
        table.rows.insert(row_id, versions).unwrap();
    }
    let ids = |state: &mut RelationalState, sql: &str| {
        let result = run(state, &identity, sql).unwrap();
        let SqlResult::Rows { rows, .. } = &result[0] else {
            panic!("{sql}: expected rows")
        };
        let mut ids = rows
            .iter()
            .map(|row| match row[0] {
                RelationalValue::Integer(id) => id,
                ref other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids
    };
    let scans = || crate::relational::rows::VISIBLE_ROW_SCANS.with(|scans| scans.get());
    let reset = || crate::relational::rows::VISIBLE_ROW_SCANS.with(|scans| scans.set(0));
    // Reference: the full visible scan exposes exactly the rows alice owns.
    // Its count includes the field-authority preflight's own domain scan.
    reset();
    let readable = ids(&mut state, "SELECT id FROM docs");
    let full_scan = scans();
    assert_eq!(readable.len(), 10, "{readable:?}");
    for (sql, low, high, take) in [
        (
            "SELECT id FROM docs WHERE id >= 3 AND id <= 12 ORDER BY id",
            3,
            12,
            usize::MAX,
        ),
        (
            "SELECT id FROM docs WHERE id > 2 AND id < 12 ORDER BY id",
            3,
            11,
            usize::MAX,
        ),
        (
            "SELECT id FROM docs WHERE id BETWEEN 4 AND 16 ORDER BY id LIMIT 3",
            4,
            16,
            3,
        ),
        (
            "SELECT id FROM docs WHERE id >= 1 AND id < 21",
            1,
            20,
            usize::MAX,
        ),
    ] {
        reset();
        let actual = ids(&mut state, sql);
        // Only the preflight scans; the query itself walks the key.
        assert_eq!(scans(), full_scan - 1, "{sql} must take the key walk");
        let expected = readable
            .iter()
            .copied()
            .filter(|id| (low..=high).contains(id))
            .take(take)
            .collect::<Vec<_>>();
        assert_eq!(actual, expected, "{sql}");
        assert!(actual.iter().all(|id| readable.contains(id)), "{sql}");
    }
    // Neither side of a join reveals a hidden row, matched or preserved.
    for sql in [
        "SELECT p.id FROM docs p LEFT JOIN docs q ON p.id = q.id + 100",
        "SELECT q.id FROM docs p RIGHT JOIN docs q ON p.id = q.id + 100",
        "SELECT COALESCE(p.id, q.id) FROM docs p FULL JOIN docs q ON p.id = q.id",
    ] {
        assert_eq!(ids(&mut state, sql), readable, "{sql}");
    }
}

#[test]
fn indexed_equality_page_skips_hidden_candidates_without_counting_them() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, bucket BIGINT NOT NULL, secret TEXT)",
    )
    .unwrap();
    let values = (1..=60)
        .map(|id| format!("({id},{},'s{id}')", id % 3))
        .collect::<Vec<_>>()
        .join(",");
    run(
        &mut state,
        &identity,
        &format!("INSERT INTO docs VALUES {values}"),
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "CREATE INDEX docs_bucket ON docs (bucket)",
    )
    .unwrap();
    // Hand every even row id to another owner, with no grant to alice.
    let table = Arc::make_mut(state.tables.get_mut("docs").unwrap().unwrap());
    for row_id in (2..=60).step_by(2) {
        let mut versions = table
            .rows
            .get(&row_id)
            .unwrap()
            .unwrap()
            .into_owned()
            .unwrap();
        let mut record = (**versions.last().unwrap().security.as_ref().unwrap()).clone();
        record.labels.owner = "other-owner".into();
        versions.last_mut().unwrap().security = Some(Metadata::adopt(record).unwrap());
        table.rows.insert(row_id, versions).unwrap();
    }
    let ids = |state: &mut RelationalState, sql: &str| {
        let result = run(state, &identity, sql).unwrap();
        let SqlResult::Rows { rows, .. } = &result[0] else {
            panic!("{sql}: expected rows")
        };
        rows.iter()
            .map(|row| match row[0] {
                RelationalValue::Integer(id) => id,
                ref other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
    };
    let mut readable = ids(&mut state, "SELECT id FROM docs");
    readable.sort_unstable();
    assert_eq!(readable.len(), 30, "{readable:?}");
    for (sql, bucket, offset, take) in [
        (
            "SELECT id FROM docs WHERE bucket = 1 ORDER BY id LIMIT 3",
            1,
            0,
            3,
        ),
        (
            "SELECT id FROM docs WHERE bucket = 2 ORDER BY id LIMIT 4 OFFSET 2",
            2,
            2,
            4,
        ),
        (
            "SELECT id FROM docs WHERE bucket = 0 AND id > 10 ORDER BY id LIMIT 5",
            0,
            0,
            5,
        ),
        (
            "SELECT id FROM docs WHERE bucket = 1 ORDER BY id LIMIT 100",
            1,
            0,
            100,
        ),
    ] {
        let expected = readable
            .iter()
            .copied()
            .filter(|id| id % 3 == bucket && (!sql.contains("id > 10") || *id > 10))
            .skip(offset)
            .take(take)
            .collect::<Vec<_>>();
        crate::relational::rows::ROW_RESOLUTIONS.with(|count| count.set(0));
        let actual = ids(&mut state, sql);
        let resolutions = crate::relational::rows::ROW_RESOLUTIONS.with(|count| count.get());
        assert_eq!(actual, expected, "{sql}");
        assert!(actual.iter().all(|id| readable.contains(id)), "{sql}");
        if take < 100 {
            // Hidden members are resolved and skipped, so the page needs more
            // than LIMIT resolutions, yet stops well short of every member.
            assert!(resolutions > offset + take, "{sql}: {resolutions}");
            assert!(resolutions < 20, "{sql}: {resolutions} resolutions");
        }
    }
}

#[test]
fn native_check_constraints_require_query_authority_before_value_validation() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT, guess TEXT, CHECK(guess=secret))",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "INSERT INTO docs VALUES(1,'hidden','hidden')",
    )
    .unwrap();
    restrict(&mut state, &[PropertyAction::Read]);
    for guess in ["hidden", "different"] {
        denied(
            &mut state,
            &identity,
            &format!("UPDATE docs SET guess='{guess}' WHERE id=1"),
        );
        denied(
            &mut state,
            &identity,
            &format!(
                "INSERT INTO docs VALUES(1,'input','input') ON CONFLICT(id) DO UPDATE SET guess='{guess}'"
            ),
        );
    }
    restrict(&mut state, &[PropertyAction::Query]);
    denied(&mut state, &identity, "SELECT secret FROM docs");
    run(
        &mut state,
        &identity,
        "UPDATE docs SET guess='hidden' WHERE id=1",
    )
    .unwrap();
    let before = state.sequence;
    assert!(matches!(
        run(&mut state, &identity, "UPDATE docs SET guess='different' WHERE id=1"),
        Err(GaussError::Sql(error)) if error.kind == crate::error::SqlErrorKind::CheckViolation
    ));
    assert_eq!(state.sequence, before);
}

#[test]
fn native_cast_and_date_expressions_require_authority_on_their_columns() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    run(&mut state, &identity, "INSERT INTO docs VALUES(1,'2026')").unwrap();
    let reads = [
        "secret::INTEGER",
        "CEIL(secret::FLOAT)",
        "FLOOR(secret::FLOAT)",
        "POSITION('2' IN secret)",
        "EXTRACT(YEAR FROM (secret || '-01-01')::DATE)",
        "DATE_PART('year', (secret || '-01-01')::DATE + INTERVAL '1 day')",
    ];
    restrict(&mut state, &[PropertyAction::Read]);
    for read in reads {
        denied(
            &mut state,
            &identity,
            &format!("SELECT id FROM docs WHERE {read} = 1"),
        );
    }
    restrict(&mut state, &[PropertyAction::Query]);
    for read in reads {
        run(
            &mut state,
            &identity,
            &format!("SELECT id FROM docs WHERE {read} = 1"),
        )
        .unwrap_or_else(|error| panic!("{read}: {error}"));
        denied(&mut state, &identity, &format!("SELECT {read} FROM docs"));
        denied(
            &mut state,
            &identity,
            &format!("UPDATE docs SET id = {read} WHERE id = 1"),
        );
    }
}

#[test]
fn native_cascade_check_constraints_require_query_authority() {
    let (_root, _authority, identity, mut state) = fixture();
    for statement in [
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
        "INSERT INTO docs VALUES(1,'parent')",
        "CREATE TABLE child(id BIGINT PRIMARY KEY, parent BIGINT REFERENCES docs(id) ON DELETE SET NULL, secret BIGINT, CHECK(parent IS NOT NULL OR secret=7))",
        "INSERT INTO child VALUES(1,1,7)",
    ] {
        run(&mut state, &identity, statement).unwrap();
    }
    let edit = |state: &mut RelationalState, query: bool| {
        let table = Arc::make_mut(state.tables.get_mut("child").unwrap().unwrap());
        let mut versions = table.rows.get(&1).unwrap().unwrap().into_owned().unwrap();
        let mut record = (**versions.last().unwrap().security.as_ref().unwrap()).clone();
        record.properties.get_mut("/secret").unwrap().actions = if query {
            BTreeSet::from([PropertyAction::Query])
        } else {
            BTreeSet::new()
        };
        versions.last_mut().unwrap().security = Some(Metadata::adopt(record).unwrap());
        table.rows.insert(1, versions).unwrap();
    };
    for secret in [7, 9] {
        let mut candidate = state.clone();
        run(
            &mut candidate,
            &identity,
            &format!("UPDATE child SET secret={secret} WHERE id=1"),
        )
        .unwrap();
        edit(&mut candidate, false);
        denied(&mut candidate, &identity, "DELETE FROM docs WHERE id=1");
        edit(&mut candidate, true);
        let before = candidate.sequence;
        let result = run(&mut candidate, &identity, "DELETE FROM docs WHERE id=1");
        if secret == 7 {
            result.unwrap();
            let rows = run(
                &mut candidate,
                &identity,
                "SELECT parent FROM child WHERE id=1",
            )
            .unwrap();
            assert!(
                matches!(&rows[0], SqlResult::Rows { rows, .. } if rows == &vec![vec![RelationalValue::Null]])
            );
        } else {
            assert!(
                matches!(result, Err(GaussError::Sql(error)) if error.kind == crate::error::SqlErrorKind::CheckViolation)
            );
            assert_eq!(
                candidate.sequence, before,
                "failed cascade must not delete the parent"
            );
            let rows = run(&mut candidate, &identity, "SELECT id FROM docs").unwrap();
            assert!(
                matches!(&rows[0], SqlResult::Rows { rows, .. } if rows == &vec![vec![RelationalValue::Integer(1)]])
            );
        }
        denied(&mut candidate, &identity, "SELECT secret FROM child");
    }
}

#[test]
fn native_column_rename_preserves_rules_and_drop_readd_does_not_revive_them() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    run(&mut state, &identity, "INSERT INTO docs VALUES(1,'hidden')").unwrap();
    restrict(&mut state, &[PropertyAction::Query, PropertyAction::Write]);
    run(
        &mut state,
        &identity,
        "ALTER TABLE docs RENAME COLUMN secret TO renamed",
    )
    .unwrap();
    denied(&mut state, &identity, "SELECT renamed FROM docs");
    run(
        &mut state,
        &identity,
        "SELECT id FROM docs WHERE renamed='hidden'",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "ALTER TABLE docs DROP COLUMN renamed",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "ALTER TABLE docs ADD COLUMN renamed TEXT DEFAULT 'new'",
    )
    .unwrap();
    denied(&mut state, &identity, "SELECT renamed FROM docs");
    denied(
        &mut state,
        &identity,
        "SELECT id FROM docs WHERE renamed='new'",
    );
    denied(
        &mut state,
        &identity,
        "UPDATE docs SET renamed='changed' WHERE id=1",
    );
    denied(&mut state, &identity, "INSERT INTO docs VALUES(2,'new')");
    let row = state
        .tables
        .get("docs")
        .unwrap()
        .rows
        .visible(1, state.sequence)
        .unwrap()
        .unwrap();
    assert!(!row.security.unwrap().properties.contains_key("/renamed"));
}

#[test]
fn native_foreign_key_probes_and_cascades_cannot_bypass_hidden_row_authority() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY)",
    )
    .unwrap();
    run(&mut state, &identity, "CREATE TABLE child(id BIGINT PRIMARY KEY, parent BIGINT REFERENCES docs(id) ON DELETE CASCADE)").unwrap();
    run(&mut state, &identity, "INSERT INTO docs VALUES(1)").unwrap();
    run(&mut state, &identity, "INSERT INTO child VALUES(10,1)").unwrap();
    let hide = |state: &mut RelationalState, name: &str, owner: &str, search: bool| {
        let table = Arc::make_mut(state.tables.get_mut(name).unwrap().unwrap());
        let mut versions = table.rows.get(&1).unwrap().unwrap().into_owned().unwrap();
        let mut record = (**versions.last().unwrap().security.as_ref().unwrap()).clone();
        record.labels.owner = owner.into();
        record.grants = if search {
            vec![crate::security::ObjectGrant {
                subject: Subject::Principal("alice".into()),
                effect: crate::security::Effect::Permit,
                actions: BTreeSet::from([Action::Search]),
                inherit: false,
            }]
        } else {
            vec![]
        };
        versions.last_mut().unwrap().security = Some(Metadata::adopt(record).unwrap());
        table.rows.insert(1, versions).unwrap();
    };
    hide(&mut state, "docs", "other-owner", false);
    denied(&mut state, &identity, "INSERT INTO child VALUES(11,1)");
    denied(&mut state, &identity, "INSERT INTO child VALUES(11,999)");
    hide(&mut state, "docs", "other-owner", true);
    run(&mut state, &identity, "INSERT INTO child VALUES(11,1)").unwrap();
    hide(&mut state, "docs", "alice", false);
    hide(&mut state, "child", "other-owner", true);
    denied(&mut state, &identity, "DELETE FROM docs WHERE id=1");
    let rows = run(&mut state, &identity, "SELECT id FROM docs").unwrap();
    assert!(matches!(&rows[0], SqlResult::Rows { rows, .. } if rows.len() == 1));
    assert_eq!(
        state
            .tables
            .get("child")
            .unwrap()
            .rows
            .visible_rows(state.sequence)
            .count(),
        2
    );
}

#[test]
fn native_authority_preflight_refuses_before_unbudgeted_identity_or_cte_copies() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY)",
    )
    .unwrap();
    let before = state.sequence;
    memory::with_storage_pool(1024, |_| {
        assert!(matches!(
            run(&mut state, &identity, "INSERT INTO docs VALUES(1)"),
            Err(GaussError::ResourceExhausted(_))
        ));
    });
    assert_eq!(state.sequence, before);
    state.request_identity = Some(Arc::new(identity));
    let ParsedRelationalStatement::Sql(statement) = parse_relational_statement(
        "WITH a AS (SELECT id FROM docs), b AS (SELECT * FROM a) SELECT * FROM b",
    )
    .unwrap() else {
        panic!()
    };
    memory::with_storage_pool(1024, |_| {
        assert!(matches!(
            preflight(&state, &statement, state.sequence),
            Err(GaussError::ResourceExhausted(_))
        ));
    });
}

#[test]
fn native_legacy_rows_require_explicit_registration_and_keep_it_on_recovery() {
    let (_unused, _authority, identity, _state) = fixture();
    let root = tempfile::tempdir().unwrap();
    let mut principal = identity.principal().clone();
    principal.installation_actions.extend([
        Action::PolicyManage,
        Action::LabelsManage,
        Action::GrantsManage,
    ]);
    principal.delegation = principal.grants.clone();
    principal.delegation[0]
        .actions
        .extend([Action::LabelsManage, Action::GrantsManage]);
    let key = IdentityAuthority::bootstrap(root.path(), principal).unwrap();
    let authority = IdentityAuthority::open(root.path()).unwrap().unwrap();
    let actor = authority.authenticate(&key.secret).unwrap();
    let journal = TransactionJournal::open(root.path()).unwrap();
    let engine = RelationalEngine::open(root.path(), Arc::clone(&journal)).unwrap();
    let audit = AuditContext {
        principal_id: "alice".into(),
        tenant_id: Some("acme".into()),
        transport: "test".into(),
        request_id: None,
    };
    for sql in [
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
        "INSERT INTO docs VALUES(41,'historical')",
    ] {
        engine
            .execute_authorized_with_audit(
                SqlExecutionRequest {
                    statements: vec![crate::SqlStatementRequest {
                        sql: sql.into(),
                        parameters: vec![],
                    }],
                    idempotency_key: None,
                    retry_id: None,
                },
                &audit,
            )
            .unwrap();
    }
    let before = engine.state.read().clone();
    denied(&mut before.clone(), &actor, "SELECT secret FROM docs");
    let mut definition = before
        .tables
        .get("docs")
        .unwrap()
        .definition
        .as_ref()
        .clone();
    assert!(definition.row_policy.is_none());
    let incarnation = uuid::Uuid::new_v4();
    definition.security_incarnation = Some(incarnation);
    definition.row_policy = Some(default_policy(&definition, &actor));
    let record = (*create(&definition, 1, Some(&actor)).unwrap().unwrap()).clone();
    let delta = chirondb_types::relational::RelationalSecurityDelta {
        table: "docs".into(),
        incarnation,
        expected_revision: 0,
        policy: definition.row_policy.unwrap(),
        records: vec![record],
    };
    let registered = engine
        .change_row_security(&actor, &authority, delta.clone(), &audit)
        .unwrap();
    let transaction = registered.committed.as_ref().unwrap();
    assert_eq!(
        transaction.prepare.audit.operation,
        "relational_authority.change"
    );
    assert_eq!(transaction.prepare.audit.details["row_bindings"], 1);
    assert!(
        !serde_json::to_string(&transaction.prepare.audit)
            .unwrap()
            .contains("historical")
    );
    assert!(
        engine
            .change_row_security(&actor, &authority, delta, &audit)
            .is_err()
    );
    drop(registered);
    drop(engine);
    drop(journal);
    let journal = TransactionJournal::open(root.path()).unwrap();
    let reopened = RelationalEngine::open(root.path(), journal).unwrap();
    let mut state = reopened.state.read().clone();
    let result = run(&mut state, &actor, "SELECT secret FROM docs WHERE id=41").unwrap();
    assert!(
        matches!(&result[0], SqlResult::Rows { rows, .. } if rows == &vec![vec![RelationalValue::Text("historical".into())]])
    );
}

#[cfg(feature = "fault-injection")]
#[test]
fn native_policy_failure_never_reopens_old_results_and_recovery_follows_journal() {
    for (failpoint, committed) in [
        ("error:transaction.before_commit", false),
        ("error:transaction.before_commit_fsync", true),
    ] {
        let (_unused, _authority, identity, _state) = fixture();
        let root = tempfile::tempdir().unwrap();
        let mut principal = identity.principal().clone();
        principal.installation_actions.extend([
            Action::PolicyManage,
            Action::LabelsManage,
            Action::GrantsManage,
        ]);
        principal.delegation = principal.grants.clone();
        principal.delegation[0]
            .actions
            .extend([Action::LabelsManage, Action::GrantsManage]);
        crate::storage_layout::initialize_empty(root.path()).unwrap();
        let key = IdentityAuthority::bootstrap(root.path(), principal).unwrap();
        let db = crate::Db::open(root.path()).unwrap();
        let actor = db
            .identity_authority()
            .unwrap()
            .authenticate(&key.secret)
            .unwrap();
        let request = |sql: &str| SqlExecutionRequest {
            statements: vec![crate::SqlStatementRequest {
                sql: sql.into(),
                parameters: vec![],
            }],
            idempotency_key: None,
            retry_id: None,
        };
        for sql in [
            "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT)",
            "INSERT INTO docs VALUES(1,'before')",
        ] {
            db.execute_sql_authorized(&actor, request(sql), "test")
                .unwrap();
        }
        let queued = db
            .execute_sql_authorized_owned(&actor, request("SELECT secret FROM docs"), "test")
            .unwrap();
        let view = db
            .relational_security_authorized(&actor, "docs", 0, 8)
            .unwrap();
        let SqlResult::Rows { rows, .. } = &view.results[0] else {
            panic!()
        };
        let RelationalValue::Json(value) = &rows[0][0] else {
            panic!()
        };
        let mut policy: chirondb_types::RelationalRowPolicy =
            serde_json::from_value(value["policy"].clone()).unwrap();
        let expected_revision = policy.revision;
        policy.revision += 1;
        let mut record: ResourceRecord =
            serde_json::from_value(value["rows"][0]["authority"].clone()).unwrap();
        record.revision = policy.revision;
        record
            .properties
            .get_mut("/secret")
            .unwrap()
            .actions
            .remove(&PropertyAction::Read);
        let delta = chirondb_types::relational::RelationalSecurityDelta {
            table: "docs".into(),
            incarnation: record.key.collection,
            expected_revision,
            policy,
            records: vec![record],
        };
        {
            let _fault = crate::failpoint::test_env(
                failpoint,
                &root.path().join("marker"),
                &root.path().join("release"),
            );
            let error = db
                .change_relational_security_authorized(&actor, delta)
                .unwrap_err();
            assert_eq!(
                matches!(error, GaussError::CommitOutcomeUnknown { .. }),
                committed,
                "{error}"
            );
        }
        assert!(serde_json::to_vec(&queued).is_err());
        assert!(serde_json::to_vec(&view).is_err());
        assert!(
            db.execute_sql_authorized(&actor, request("SELECT secret FROM docs"), "test")
                .is_err()
        );
        drop(actor);
        drop(db);
        let db = crate::Db::open(root.path()).unwrap();
        let actor = db
            .identity_authority()
            .unwrap()
            .authenticate(&key.secret)
            .unwrap();
        let recovered =
            db.execute_sql_authorized(&actor, request("SELECT secret FROM docs"), "test");
        assert_eq!(
            recovered.is_err(),
            committed,
            "recovery must follow durable decision"
        );
        assert!(
            serde_json::to_vec(&queued).is_err(),
            "reopening cannot revive an old handle"
        );
    }
}

#[test]
fn native_column_read_query_write_are_separate_before_index_and_cte_evaluation() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "INSERT INTO docs VALUES (1,'hidden')",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "CREATE INDEX secret_idx ON docs(secret)",
    )
    .unwrap();
    restrict(&mut state, &[PropertyAction::Read]);
    assert!(run(&mut state, &identity, "SELECT secret FROM docs").is_ok());
    for query in [
        "SELECT id FROM docs WHERE secret='hidden'",
        "SELECT id FROM docs WHERE secret='not-present'",
        "SELECT id FROM docs WHERE secret IN ('hidden')",
        "SELECT id FROM docs WHERE secret NOT IN ('not-present')",
        "SELECT id FROM docs WHERE secret IN (SELECT secret FROM docs)",
        "SELECT id FROM docs WHERE id IN (SELECT id FROM docs WHERE secret='hidden')",
        "UPDATE docs SET id=2 WHERE secret IN ('hidden')",
        "DELETE FROM docs WHERE secret NOT IN ('not-present')",
        "SELECT secret FROM docs ORDER BY secret LIMIT 1",
        "SELECT secret AS s FROM docs ORDER BY s LIMIT 1",
        "SELECT secret AS s FROM docs ORDER BY 1 LIMIT 1",
        "SELECT DISTINCT secret FROM docs",
        "SELECT DISTINCT ON (secret) id FROM docs",
        "WITH a AS (SELECT id,secret AS s FROM docs) SELECT DISTINCT ON (s) id FROM a",
        "SELECT COUNT(secret) FROM docs",
        "SELECT secret FROM docs GROUP BY secret",
        "WITH a AS (SELECT id,secret AS s FROM docs) SELECT id FROM a WHERE s='hidden'",
        "WITH a(k,s) AS (SELECT id,secret FROM docs), b AS (SELECT k,s FROM a) SELECT k FROM b WHERE s='not-present'",
        "SELECT p.id FROM docs p JOIN docs q ON p.secret=q.secret",
        "SELECT p.id FROM docs p JOIN docs q ON p.id=q.id AND q.secret='hidden'",
        "SELECT p.id FROM docs p FULL JOIN docs q ON COALESCE(p.secret,'')=COALESCE(q.secret,'')",
        "SELECT COUNT(*) FROM docs p RIGHT JOIN docs q ON p.id=q.id AND (p.secret IS NULL)=(q.secret IS NULL)",
        "UPDATE docs SET id=2 WHERE secret='hidden'",
        "DELETE FROM docs WHERE secret='not-present'",
        "UPDATE docs SET secret='hidden' WHERE id=1",
        "UPDATE docs SET secret='replacement' WHERE id=1",
    ] {
        denied(&mut state, &identity, query);
    }
    restrict(&mut state, &[PropertyAction::Query]);
    let result = run(
        &mut state,
        &identity,
        "SELECT id FROM docs WHERE secret='hidden'",
    )
    .unwrap();
    assert!(matches!(&result[0], SqlResult::Rows { rows, .. } if rows.len() == 1));
    denied(&mut state, &identity, "SELECT secret FROM docs");
    denied(
        &mut state,
        &identity,
        "UPDATE docs SET secret='hidden' WHERE id=1",
    );
    restrict(&mut state, &[PropertyAction::Write]);
    run(
        &mut state,
        &identity,
        "UPDATE docs SET secret='changed' WHERE id=1",
    )
    .unwrap();
    denied(
        &mut state,
        &identity,
        "UPDATE docs SET secret='again' WHERE id=1 RETURNING secret",
    );
    denied(
        &mut state,
        &identity,
        "SELECT id FROM docs WHERE secret='changed'",
    );
    restrict(
        &mut state,
        &[
            PropertyAction::Read,
            PropertyAction::Query,
            PropertyAction::Write,
        ],
    );
    for query in [
        "SELECT DISTINCT ON (secret) id FROM docs",
        "SELECT id FROM docs WHERE secret IN ('changed')",
        "SELECT id FROM docs WHERE secret IN (SELECT secret FROM docs)",
        "SELECT id FROM docs WHERE id IN (SELECT id FROM docs WHERE secret='changed')",
    ] {
        let result = run(&mut state, &identity, query).unwrap();
        assert!(matches!(&result[0], SqlResult::Rows { rows, .. } if rows.len()==1));
    }
    let rows = run(&mut state, &identity, "SELECT secret FROM docs WHERE id=1").unwrap();
    assert!(
        matches!(&rows[0], SqlResult::Rows { rows, .. } if rows[0][0] == RelationalValue::Text("changed".into()))
    );
}

#[test]
fn native_mvcc_rewrite_and_replay_preserve_authority() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    run(&mut state, &identity, "INSERT INTO docs VALUES (1,'a')").unwrap();
    let original = stored(state.tables.get("docs").unwrap(), 1, state.sequence)
        .unwrap()
        .unwrap();
    run(
        &mut state,
        &identity,
        "UPDATE docs SET secret='b' WHERE id=1",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "ALTER TABLE docs ALTER COLUMN secret TYPE TEXT",
    )
    .unwrap();
    let table = state.tables.get("docs").unwrap();
    assert_eq!(stored(table, 1, state.sequence).unwrap().unwrap(), original);
    let version = table.rows.visible(1, state.sequence).unwrap().unwrap();
    let serialized = serde_json::to_vec(&version).unwrap();
    let restored: RowVersion = serde_json::from_slice(&serialized).unwrap();
    assert_eq!(restored.security.as_deref(), Some(&original));
    assert_eq!(restored.values[1], RelationalValue::Text("b".into()));
    // An older row without authority remains invisible, even to the table owner.
    let table = Arc::make_mut(state.tables.get_mut("docs").unwrap().unwrap());
    let mut versions = table.rows.get(&1).unwrap().unwrap().into_owned().unwrap();
    versions.last_mut().unwrap().security = None;
    table.rows.insert(1, versions).unwrap();
    let result = run(&mut state, &identity, "SELECT secret FROM docs").unwrap();
    assert!(matches!(&result[0], SqlResult::Rows { rows, .. } if rows.is_empty()));
}

#[test]
fn native_queued_output_and_old_snapshot_fail_after_policy_epoch_closes() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "INSERT INTO docs VALUES (1,'secret')",
    )
    .unwrap();
    let request = SqlExecutionRequest {
        statements: vec![crate::SqlStatementRequest {
            sql: "SELECT secret FROM docs".into(),
            parameters: vec![],
        }],
        idempotency_key: None,
        retry_id: None,
    };
    let prepared = prepare_execution(
        state.clone(),
        request.clone(),
        false,
        true,
        Some("acme"),
        Some(&identity),
        false,
    )
    .unwrap();
    let memory = output::reserve_results(&prepared.results).unwrap();
    let response = SqlResponse::new(
        SqlExecutionResponse {
            transaction_id: None,
            snapshot: state.sequence,
            committed: true,
            outcome: SqlOutcome::Committed,
            commit_sequence: None,
            retryable: false,
            results: prepared.results,
        },
        memory,
    )
    .with_publication(prepared.publication);
    assert!(serde_json::to_vec(&response).is_ok());
    let old_snapshot = state.clone();
    state
        .tables
        .get("docs")
        .unwrap()
        .policy_epoch
        .as_ref()
        .unwrap()
        .close_and_drain()
        .unwrap();
    assert!(serde_json::to_vec(&response).is_err());
    assert!(
        prepare_execution(
            old_snapshot,
            request,
            false,
            true,
            Some("acme"),
            Some(&identity),
            false
        )
        .is_err()
    );
    // Failed revocation can restore service with a fresh epoch, never reopen
    // an epoch retained by an already-computed result.
    Arc::make_mut(state.tables.get_mut("docs").unwrap().unwrap()).policy_epoch =
        Some(crate::security::Epoch::new(1));
    run(&mut state, &identity, "SELECT secret FROM docs").unwrap();
    assert!(response.consume(|_| Ok(())).is_err());
}

/// New rows inherit the default template, so INSERT ... RETURNING is judged
/// against the authority of the row being created rather than existing rows.
fn template_secret(state: &mut RelationalState, actions: &[PropertyAction]) {
    let table = Arc::make_mut(state.tables.get_mut("docs").unwrap().unwrap());
    let mut definition = (*table.definition).clone();
    let config = definition.row_policy.as_mut().unwrap();
    let template = config
        .policy
        .templates
        .get_mut(&config.default_template)
        .unwrap();
    template.properties.get_mut("/secret").unwrap().actions = actions.iter().copied().collect();
    table.definition = super::super::schema::Schema::adopt(definition).unwrap();
}
fn stored_secret(state: &RelationalState, row_id: u64) -> Option<RelationalValue> {
    state
        .tables
        .get("docs")
        .unwrap()
        .rows
        .visible(row_id, state.sequence)
        .unwrap()
        .map(|version| version.values[1].clone())
}
fn returned(result: Result<Vec<SqlResult>>) -> Vec<Vec<RelationalValue>> {
    match result.unwrap().pop() {
        Some(SqlResult::Rows { rows, .. }) => rows,
        other => panic!("expected RETURNING rows, got {other:?}"),
    }
}

#[test]
fn native_returning_requires_field_read_before_any_mutation() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret TEXT)",
    )
    .unwrap();
    // Write without Read on /secret: SELECT refuses the column outright, so
    // RETURNING must refuse the whole statement rather than redact it.
    template_secret(&mut state, &[PropertyAction::Write]);
    for sql in [
        "INSERT INTO docs VALUES (1,'hidden') RETURNING secret",
        "INSERT INTO docs VALUES (1,'hidden') RETURNING *",
        "INSERT INTO docs VALUES (1,'hidden') RETURNING docs.*",
        "INSERT INTO docs VALUES (1,'hidden') RETURNING id, secret AS s",
        "INSERT INTO docs VALUES (1,'hidden') RETURNING record_ref('docs', secret)",
        "INSERT INTO docs VALUES (1,'hidden') ON CONFLICT DO NOTHING RETURNING secret",
    ] {
        denied(&mut state, &identity, sql);
        assert_eq!(stored_secret(&state, 1), None, "{sql} must not insert");
    }
    // A denied RETURNING aborts the whole request, including earlier writes.
    let before = state.sequence;
    let batch = run_batch(
        &mut state,
        &identity,
        "acme",
        &[
            "INSERT INTO docs VALUES (2,'first')",
            "INSERT INTO docs VALUES (3,'second') RETURNING secret",
        ],
    );
    assert!(
        matches!(batch, Err(GaussError::Security(SecurityError::Forbidden))),
        "{batch:?}"
    );
    assert_eq!(state.sequence, before);
    assert_eq!(stored_secret(&state, 2), None);
    // Expressions over the column never become an unchecked output channel.
    assert!(
        run(
            &mut state,
            &identity,
            "INSERT INTO docs VALUES (1,'hidden') RETURNING upper(secret)",
        )
        .is_err()
    );
    assert_eq!(state.sequence, before);
    // Readable output columns and blind writes keep working.
    assert_eq!(
        returned(run(
            &mut state,
            &identity,
            "INSERT INTO docs VALUES (1,'hidden') RETURNING id",
        )),
        vec![vec![RelationalValue::Integer(1)]]
    );
    // Existing row: Query+Write but no Read on /secret.
    restrict(&mut state, &[PropertyAction::Query, PropertyAction::Write]);
    for sql in [
        "UPDATE docs SET secret='changed' WHERE id=1 RETURNING secret",
        "UPDATE docs SET secret='changed' WHERE id=1 RETURNING *",
        "UPDATE docs SET secret='changed' WHERE id=1 RETURNING id, record_ref('docs', secret)",
        "DELETE FROM docs WHERE id=1 RETURNING secret",
        "DELETE FROM docs WHERE id=1 RETURNING *",
        "DELETE FROM docs WHERE id=1 RETURNING record_ref('docs', secret)",
        "INSERT INTO docs VALUES (1,'x') ON CONFLICT(id) DO UPDATE SET id=EXCLUDED.id RETURNING secret",
    ] {
        denied(&mut state, &identity, sql);
        assert_eq!(
            stored_secret(&state, 1),
            Some(RelationalValue::Text("hidden".into())),
            "{sql} must not mutate"
        );
    }
    assert_eq!(
        returned(run(
            &mut state,
            &identity,
            "UPDATE docs SET secret='changed' WHERE id=1 RETURNING id",
        )),
        vec![vec![RelationalValue::Integer(1)]]
    );
    // Read restores the ordinary RETURNING contract on the same principal.
    restrict(
        &mut state,
        &[
            PropertyAction::Read,
            PropertyAction::Query,
            PropertyAction::Write,
        ],
    );
    assert_eq!(
        returned(run(
            &mut state,
            &identity,
            "UPDATE docs SET secret='again' WHERE id=1 RETURNING secret",
        )),
        vec![vec![RelationalValue::Text("again".into())]]
    );
    assert_eq!(
        returned(run(
            &mut state,
            &identity,
            "DELETE FROM docs WHERE id=1 RETURNING *",
        )),
        vec![vec![
            RelationalValue::Integer(1),
            RelationalValue::Text("again".into())
        ]]
    );
    template_secret(
        &mut state,
        &[
            PropertyAction::Read,
            PropertyAction::Query,
            PropertyAction::Write,
        ],
    );
    assert_eq!(
        returned(run(
            &mut state,
            &identity,
            "INSERT INTO docs VALUES (4,'visible') RETURNING *",
        )),
        vec![vec![
            RelationalValue::Integer(4),
            RelationalValue::Text("visible".into())
        ]]
    );
}

#[test]
fn native_sql_rows_and_schema_are_bound_to_the_caller_tenant() {
    let (_root, _authority, alice, mut state) = fixture();
    for sql in [
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret TEXT)",
        "INSERT INTO docs VALUES (1,'acme-secret')",
        "CREATE INDEX secret_idx ON docs(secret)",
    ] {
        run(&mut state, &alice, sql).unwrap();
    }
    // A fully privileged principal of another tenant, including Schema.
    let other_root = tempfile::tempdir().unwrap();
    let key = IdentityAuthority::bootstrap(
        other_root.path(),
        PrincipalRecord {
            id: "bob".into(),
            tenant: "globex".into(),
            enabled: true,
            attributes: SubjectAttributes {
                department: "Security".into(),
                clearance: Classification::Restricted,
            },
            grants: vec![ScopeGrant {
                tenants: BTreeSet::from(["globex".into()]),
                collections: BTreeSet::from(["docs".into(), "ledger".into()]),
                actions: BTreeSet::from([
                    Action::Read,
                    Action::Create,
                    Action::Update,
                    Action::Delete,
                ]),
            }],
            installation_actions: BTreeSet::from([Action::IdentityManage, Action::Schema]),
            delegation: vec![],
        },
    )
    .unwrap();
    // Keep the authority open: dropping it cancels its identities.
    let other_authority = IdentityAuthority::open(other_root.path()).unwrap().unwrap();
    let bob = other_authority.authenticate(&key.secret).unwrap();
    let hidden =
        |state: &mut RelationalState, identity: &AuthenticatedIdentity, tenant: &str, sql: &str| {
            let before = state.sequence;
            let result = run_batch(state, identity, tenant, &[sql]);
            assert!(
                matches!(result, Err(GaussError::Security(SecurityError::NotFound))),
                "{tenant}: {sql}: {result:?}"
            );
            assert_eq!(state.sequence, before, "{sql} must not publish");
        };
    for sql in [
        "SELECT secret FROM docs",
        "SELECT id FROM docs WHERE secret='acme-secret'",
        "INSERT INTO docs VALUES (2,'globex')",
        "INSERT INTO docs VALUES (2,'globex') RETURNING *",
        "INSERT INTO docs VALUES (1,'globex') ON CONFLICT(id) DO UPDATE SET secret='globex' RETURNING secret",
        "UPDATE docs SET secret='globex' RETURNING secret",
        "DELETE FROM docs RETURNING *",
        "CREATE TABLE docs (id BIGINT PRIMARY KEY)",
        "ALTER TABLE docs ADD COLUMN stolen TEXT",
        "ALTER TABLE docs RENAME TO stolen",
        "CREATE INDEX stolen_idx ON docs(secret)",
        "DROP INDEX secret_idx",
        "DROP TABLE docs",
    ] {
        hidden(&mut state, &bob, "globex", sql);
    }
    assert_eq!(
        stored_secret(&state, 1),
        Some(RelationalValue::Text("acme-secret".into()))
    );
    assert_eq!(stored_secret(&state, 2), None);
    // A caller cannot claim another tenant's scope for its own identity.
    assert!(matches!(
        run_batch(&mut state, &bob, "acme", &["SELECT secret FROM docs"]),
        Err(GaussError::Security(SecurityError::Forbidden))
    ));
    // Each tenant keeps full control of its own schema, invisible to the other.
    for sql in [
        "CREATE TABLE ledger (id BIGINT PRIMARY KEY)",
        "INSERT INTO ledger VALUES (1)",
    ] {
        run_batch(&mut state, &bob, "globex", &[sql])
            .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
    }
    // A subquery in a write to the caller's own table reads the other table.
    for sql in [
        "UPDATE ledger SET id=(SELECT id FROM docs) RETURNING id",
        "UPDATE ledger SET id=2 WHERE id IN (SELECT id FROM docs)",
        "DELETE FROM ledger WHERE NOT EXISTS (SELECT 1 FROM docs WHERE secret='x')",
    ] {
        hidden(&mut state, &bob, "globex", sql);
    }
    for sql in [
        "SELECT id FROM ledger",
        "INSERT INTO ledger VALUES (2) RETURNING id",
        "UPDATE ledger SET id=3 RETURNING id",
        "DELETE FROM ledger RETURNING id",
        "ALTER TABLE ledger ADD COLUMN stolen TEXT",
        "DROP TABLE ledger",
    ] {
        hidden(&mut state, &alice, "acme", sql);
    }
    assert_eq!(
        returned(run_batch(
            &mut state,
            &bob,
            "globex",
            &["SELECT id FROM ledger"]
        )),
        vec![vec![RelationalValue::Integer(1)]]
    );
}

#[test]
fn update_assignment_reading_a_column_requires_read_on_that_column() {
    let (_root, _authority, identity, mut state) = fixture();
    run(
        &mut state,
        &identity,
        "CREATE TABLE docs(id BIGINT PRIMARY KEY, secret TEXT, copy TEXT)",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "INSERT INTO docs VALUES(1,'hidden','')",
    )
    .unwrap();
    run(
        &mut state,
        &identity,
        "UPDATE docs SET copy = secret || '' WHERE id=1",
    )
    .unwrap();
    restrict(&mut state, &[PropertyAction::Query, PropertyAction::Write]);
    denied(
        &mut state,
        &identity,
        "UPDATE docs SET copy = secret WHERE id=1",
    );
    denied(
        &mut state,
        &identity,
        "UPDATE docs SET copy = secret || 'x' WHERE id=1",
    );
    for sql in [
        "UPDATE docs SET copy = lower(secret) WHERE id=1",
        "UPDATE docs SET copy = CASE WHEN secret IS NULL THEN 'a' ELSE 'b' END WHERE id=1",
        "UPDATE docs SET copy = substring(secret FROM 1 FOR 1) WHERE id=1",
        "SELECT CASE WHEN secret = 'hidden' THEN 1 ELSE 0 END FROM docs",
        "SELECT upper(secret) FROM docs",
    ] {
        denied(&mut state, &identity, sql);
    }
    // A blind write that reads nothing stays allowed.
    run(
        &mut state,
        &identity,
        "UPDATE docs SET copy = 'blind' WHERE id=1",
    )
    .unwrap();
}

#[test]
fn subquery_in_update_or_delete_requires_read_on_its_table() {
    let (_root, _authority, alice, mut state) = fixture();
    for sql in [
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret TEXT)",
        "CREATE TABLE child (id BIGINT PRIMARY KEY, note TEXT)",
        "INSERT INTO docs VALUES (1,'acme-secret')",
        "INSERT INTO child VALUES (1,'a'),(2,'b')",
    ] {
        run(&mut state, &alice, sql).unwrap();
    }
    // The same principal, so rows stay visible; this key has no grant on `docs`.
    let other = tempfile::tempdir().unwrap();
    let key = IdentityAuthority::bootstrap(
        other.path(),
        PrincipalRecord {
            id: "alice".into(),
            tenant: "acme".into(),
            enabled: true,
            attributes: SubjectAttributes {
                department: "Security".into(),
                clearance: Classification::Restricted,
            },
            grants: vec![ScopeGrant {
                tenants: BTreeSet::from(["acme".into()]),
                collections: BTreeSet::from(["child".into()]),
                actions: BTreeSet::from([Action::Read, Action::Update, Action::Delete]),
            }],
            installation_actions: BTreeSet::from([Action::IdentityManage]),
            delegation: vec![],
        },
    )
    .unwrap();
    let authority = IdentityAuthority::open(other.path()).unwrap().unwrap();
    let limited = authority.authenticate(&key.secret).unwrap();
    for sql in [
        "SELECT secret FROM docs",
        "UPDATE child SET note=(SELECT secret FROM docs) RETURNING note",
        "UPDATE child SET note='x' WHERE id IN (SELECT id FROM docs)",
        "UPDATE child SET note='x' WHERE EXISTS (SELECT 1 FROM docs WHERE secret='acme-secret')",
        "UPDATE child SET note='x' WHERE id IN (SELECT id FROM child WHERE id IN (SELECT id FROM docs))",
        "DELETE FROM child WHERE id IN (SELECT id FROM docs)",
        "DELETE FROM child WHERE id = 1 AND NOT EXISTS (SELECT 1 FROM docs WHERE secret='x')",
    ] {
        denied(&mut state, &limited, sql);
    }
    // Expressions, joins, windows and derived tables do not hide the read.
    for sql in [
        "SELECT COALESCE((SELECT secret FROM docs), '') FROM child",
        "SELECT id FROM child WHERE CASE WHEN EXISTS (SELECT 1 FROM docs) THEN 1 ELSE 0 END = 1",
        "SELECT id FROM child WHERE note LIKE (SELECT secret FROM docs)",
        "SELECT SUM(CASE WHEN id IN (SELECT id FROM docs) THEN 1 ELSE 0 END) FROM child",
        "SELECT id FROM child ORDER BY COALESCE((SELECT secret FROM docs), '')",
        "SELECT RANK() OVER (ORDER BY (SELECT secret FROM docs)) FROM child",
        "SELECT x.s FROM (SELECT secret AS s FROM docs) x",
        "SELECT c.id FROM child c JOIN child d ON c.id = d.id AND EXISTS (SELECT 1 FROM docs)",
        "SELECT id FROM child GROUP BY id HAVING COUNT(*) IN (SELECT id FROM docs)",
        "UPDATE child SET note=COALESCE((SELECT secret FROM docs),'') RETURNING note",
        "UPDATE child SET note=CASE WHEN EXISTS (SELECT 1 FROM docs) THEN 'yes' ELSE 'no' END RETURNING note",
        "UPDATE child SET note='x' WHERE CASE WHEN EXISTS (SELECT 1 FROM docs) THEN 1 ELSE 0 END = 1",
        "UPDATE child SET note='x' WHERE note LIKE (SELECT secret FROM docs)",
    ] {
        denied(&mut state, &limited, sql);
    }
    // With the grant, and on a table the key may read, the same shapes work.
    for (identity, sql) in [
        (
            &alice,
            "UPDATE child SET note=(SELECT secret FROM docs) WHERE id IN (SELECT id FROM docs)",
        ),
        (
            &limited,
            "DELETE FROM child WHERE id IN (SELECT id FROM child WHERE note='acme-secret')",
        ),
    ] {
        assert!(
            matches!(
                run(&mut state, identity, sql).unwrap()[0],
                SqlResult::Mutation { affected_rows: 1 }
            ),
            "{sql}"
        );
    }
}

#[test]
fn native_columns_inside_derived_tables_and_windows_keep_their_authority() {
    let (_root, _authority, identity, mut state) = fixture();
    for sql in [
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret TEXT)",
        "INSERT INTO docs VALUES (1,'hidden')",
    ] {
        run(&mut state, &identity, sql).unwrap();
    }
    let read = "SELECT d.s FROM (SELECT secret AS s FROM docs) d";
    let queries = [
        "SELECT d.id FROM (SELECT id, secret FROM docs) d WHERE d.secret='hidden'",
        "SELECT d.k FROM (SELECT id, secret FROM docs) AS d (k, s) WHERE d.s='hidden'",
        "SELECT d.id FROM (SELECT id FROM docs WHERE secret='hidden') d",
        "SELECT b.id FROM (SELECT a.id FROM (SELECT id, secret AS s FROM docs) a WHERE a.s='hidden') b",
        "SELECT p.id FROM docs p JOIN (SELECT secret AS s FROM docs) q ON p.secret=q.s",
        "SELECT DISTINCT ON (secret) id FROM docs ORDER BY secret",
        "SELECT DISTINCT ON (secret) id FROM docs",
        "SELECT id, RANK() OVER (PARTITION BY secret) FROM docs",
        "SELECT id, RANK() OVER (ORDER BY secret) FROM docs",
        "SELECT id, RANK() OVER w FROM docs WINDOW w AS (ORDER BY secret)",
        "SELECT id FROM docs ORDER BY RANK() OVER (ORDER BY secret)",
        // The output called `secret` is not what the window sorts by.
        "SELECT id AS secret FROM docs ORDER BY RANK() OVER (ORDER BY secret)",
        "SELECT d.id, RANK() OVER (ORDER BY d.s) FROM (SELECT id, secret AS s FROM docs) d",
    ];
    restrict(&mut state, &[PropertyAction::Read]);
    assert!(run(&mut state, &identity, read).is_ok());
    for query in queries {
        denied(&mut state, &identity, query);
    }
    denied(
        &mut state,
        &identity,
        "SELECT id, LAG(secret) OVER (ORDER BY id) FROM docs",
    );
    restrict(&mut state, &[PropertyAction::Query]);
    denied(&mut state, &identity, read);
    denied(
        &mut state,
        &identity,
        "SELECT id, FIRST_VALUE(secret) OVER (ORDER BY id) FROM docs",
    );
    restrict(&mut state, &[PropertyAction::Read, PropertyAction::Query]);
    for query in queries {
        let result = run(&mut state, &identity, query).unwrap();
        assert!(
            matches!(&result[0], SqlResult::Rows { rows, .. } if rows.len() == 1),
            "{query}"
        );
    }
}

#[test]
fn native_percentile_and_filter_columns_need_their_authority() {
    let (_root, _authority, identity, mut state) = fixture();
    for sql in [
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret BIGINT)",
        "INSERT INTO docs VALUES (1, 42)",
    ] {
        run(&mut state, &identity, sql).unwrap();
    }
    let queries = [
        // The answer is a value of the column, as for MIN.
        "SELECT PERCENTILE_CONT(0) WITHIN GROUP (ORDER BY secret) FROM docs",
        "SELECT PERCENTILE_DISC(0) WITHIN GROUP (ORDER BY secret) FROM docs",
        "SELECT MEDIAN(secret) FROM docs",
        "SELECT STDDEV_POP(secret) FROM docs",
        "SELECT COUNT(*) FILTER (WHERE secret = 42) FROM docs",
        "SELECT p FROM (SELECT PERCENTILE_CONT(0) WITHIN GROUP (ORDER BY secret) AS p FROM docs) d",
    ];
    for actions in [PropertyAction::Read, PropertyAction::Query] {
        restrict(&mut state, &[actions]);
        for query in queries {
            denied(&mut state, &identity, query);
        }
    }
    restrict(&mut state, &[PropertyAction::Read, PropertyAction::Query]);
    for query in queries {
        run(&mut state, &identity, query).unwrap();
    }
}

#[test]
fn native_union_all_columns_keep_the_authority_of_every_query() {
    let (_root, _authority, identity, mut state) = fixture();
    for sql in [
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, secret BIGINT)",
        "INSERT INTO docs VALUES (1, 42)",
    ] {
        run(&mut state, &identity, sql).unwrap();
    }
    let read = "SELECT id FROM docs UNION ALL SELECT secret FROM docs";
    let queries = [
        "SELECT id FROM docs UNION ALL SELECT id FROM docs WHERE secret = 42",
        "SELECT id FROM docs WHERE secret = 42 UNION ALL SELECT id FROM docs",
        // The second query decides the order as much as the first does.
        "SELECT id AS n FROM docs UNION ALL SELECT secret FROM docs ORDER BY n",
        "SELECT id AS n FROM docs UNION ALL SELECT secret FROM docs ORDER BY 1",
        "SELECT n FROM (SELECT id AS n FROM docs UNION ALL SELECT secret FROM docs) d WHERE n > 0",
        // Without ALL the values decide which rows stay, as in SELECT DISTINCT.
        "SELECT id FROM docs UNION SELECT secret FROM docs",
        "SELECT secret FROM docs UNION SELECT id FROM docs UNION ALL SELECT id FROM docs",
    ];
    // What UNION ALL adds after a UNION is not compared with anything.
    let added = "SELECT id FROM docs UNION SELECT id FROM docs UNION ALL SELECT secret FROM docs";
    restrict(&mut state, &[PropertyAction::Read]);
    run(&mut state, &identity, read).unwrap();
    run(&mut state, &identity, added).unwrap();
    for query in queries {
        denied(&mut state, &identity, query);
    }
    restrict(&mut state, &[PropertyAction::Query]);
    denied(&mut state, &identity, read);
    restrict(&mut state, &[PropertyAction::Read, PropertyAction::Query]);
    for query in queries.into_iter().chain([read]) {
        run(&mut state, &identity, query).unwrap();
    }
}
