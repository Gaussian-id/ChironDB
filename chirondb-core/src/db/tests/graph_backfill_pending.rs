//! `graph_backfill_pending` must answer in O(1) on every traversal while
//! remaining exactly equal to the full `id_index` scan in every state.

use super::*;
use crate::{
    graph::{
        ConfigureEdgeTypeRequest, GraphDirection, GraphRelationScope, GraphTraverseRequest,
        GraphWarning, RelateRequest, TraversalBudget,
    },
    graph_resolver::live_nid_lookups,
    tenant::TenantScope,
};

/// Resolver lookups one depth-2 traversal may spend, independent of how many
/// points the collection holds (20 non-anchor nodes in the fixture below).
const TRAVERSAL_LOOKUP_BOUND: u64 = 128;

fn scope() -> TenantScope {
    TenantScope::tenant("backfill-pending", "acme")
}

/// Assert the O(1) answer equals the reference scan and that every live
/// binding names an indexed point; return the answer.
fn assert_parity(db: &Db, name: &str) -> bool {
    let coll = db.get_coll(name).unwrap();
    let collection = coll.read();
    if let Some(resolver) = &collection.graph_resolver {
        for (point_id, _) in resolver.live_bindings() {
            assert!(
                collection.id_index.contains_key(point_id),
                "live binding '{point_id}' has no indexed point"
            );
        }
    }
    let fast = collection.graph_backfill_pending();
    assert_eq!(fast, collection.graph_backfill_pending_by_scan());
    fast
}

fn configure_links(db: &Db, name: &str) {
    db.configure_edge_type_scoped(
        name,
        ConfigureEdgeTypeRequest {
            name: "links".into(),
            weight_property: None,
        },
        true,
        &scope(),
    )
    .unwrap();
}

fn relate(db: &Db, name: &str, source: &str, target: &str) {
    db.relate_scoped(
        name,
        RelateRequest {
            source_point_id: source.into(),
            target_point_id: target.into(),
            edge_type: "links".into(),
            properties: json!({}),
            scope: GraphRelationScope::Local,
            idempotency_key: None,
        },
        true,
        &scope(),
    )
    .unwrap();
}

fn traverse(
    db: &Db,
    name: &str,
    anchor: &str,
    max_depth: u32,
) -> crate::graph::GraphTraversalResult {
    db.traverse_scoped(
        name,
        GraphTraverseRequest {
            anchors: vec![anchor.into()],
            edge_types: vec!["links".into()],
            direction: GraphDirection::Outgoing,
            node_filter: None,
            edge_filter: None,
            budget: TraversalBudget {
                max_depth,
                ..TraversalBudget::default()
            },
        },
        &scope(),
    )
    .unwrap()
}

fn sorted_ids(result: &crate::graph::GraphTraversalResult) -> Vec<String> {
    let mut ids = result
        .nodes
        .iter()
        .map(|node| node.point_id.clone())
        .collect::<Vec<_>>();
    ids.sort();
    ids
}

/// `points` bound graph nodes; `hub -> a{i} -> b{i}{j}` (4 x 4) is the only
/// topology, so a depth-2 traversal returns 20 nodes at every size.
fn bound_fixture(db: &Db, name: &str, points: usize) {
    let mut config = ls_vec_config(name);
    config.streamer_max_bytes = usize::MAX;
    db.create_collection(config).unwrap();
    db.set_graph_lifecycle_scoped(name, true, true, &scope())
        .unwrap();
    let mut ids = vec!["hub".to_string()];
    for i in 0..4 {
        ids.push(format!("a{i}"));
        for j in 0..4 {
            ids.push(format!("b{i}{j}"));
        }
    }
    let topology = ids.len();
    ids.extend((topology..points).map(|index| format!("filler-{index:06}")));
    for chunk in ids.chunks(2_000) {
        db.upsert(
            name,
            chunk
                .iter()
                .enumerate()
                .map(|(index, id)| graph_point(id, index as f32, "acme"))
                .collect(),
        )
        .unwrap();
    }
    configure_links(db, name);
    for i in 0..4 {
        relate(db, name, "hub", &format!("a{i}"));
        for j in 0..4 {
            relate(db, name, &format!("a{i}"), &format!("b{i}{j}"));
        }
    }
    assert!(!assert_parity(db, name));
}

#[test]
fn graph_traversal_backfill_check_is_independent_of_collection_size() {
    let mut observed = Vec::new();
    for points in [1_000, 10_000] {
        let temp = TempDir::new().unwrap();
        let db = Db::open(temp.path()).unwrap();
        bound_fixture(&db, "docs", points);
        let before = live_nid_lookups();
        let result = traverse(&db, "docs", "hub", 2);
        let lookups = live_nid_lookups() - before;
        assert_eq!(result.nodes.len(), 20);
        assert!(result.warnings.is_empty());
        observed.push((points, lookups));
    }
    println!("depth-2 traversal live_nid lookups (points, lookups): {observed:?}");
    for (points, lookups) in observed {
        assert!(
            lookups <= TRAVERSAL_LOOKUP_BOUND,
            "{points} points: one depth-2 traversal performed {lookups} live_nid lookups (bound {TRAVERSAL_LOOKUP_BOUND})"
        );
    }
}

/// Assign handles to `point_ids` exactly as one backfill batch would.
fn assign_handles(db: &Db, name: &str, point_ids: &[&str]) {
    let nids = db
        .graph_identity
        .allocate_nids(std::num::NonZeroU64::new(point_ids.len() as u64).unwrap())
        .unwrap()
        .nids()
        .collect::<Vec<_>>();
    let coll = db.get_coll(name).unwrap();
    let mut collection = coll.write();
    let graph_epoch = collection.graph_lifecycle.epoch().unwrap();
    db.commit_graph_batch_locked(
        &mut collection,
        GraphBatch {
            graph_epoch,
            handle_assignments: point_ids
                .iter()
                .zip(nids)
                .map(|(point_id, nid)| crate::wal::GraphHandleAssignment {
                    point_id: (*point_id).into(),
                    nid,
                })
                .collect(),
            ..GraphBatch::default()
        },
        true,
    )
    .unwrap();
}

fn suppress_backfill_worker(db: &Db, name: &str, suppressed: bool) {
    db.get_coll(name).unwrap().write().graph_backfill_in_flight = suppressed;
}

fn finish_backfill(db: &Db, name: &str) {
    suppress_backfill_worker(db, name, false);
    db.start_graph_handle_backfill(name);
    wait_for_graph_backfill(db, name);
}

fn live_nid(db: &Db, name: &str, point_id: &str) -> Option<crate::graph::Nid> {
    db.get_coll(name)
        .unwrap()
        .read()
        .graph_resolver
        .as_ref()
        .and_then(|resolver| resolver.live_nid(point_id))
}

#[test]
fn closing_waits_for_a_running_backfill_so_the_directory_reopens() {
    let sandbox = TempDir::new().unwrap();
    let root = sandbox.path().join("db");
    let name = "docs";
    let db = Db::open(&root).unwrap();
    db.create_collection(ls_vec_config(name)).unwrap();
    db.upsert(name, vec![graph_point("legacy", 1.0, "acme")])
        .unwrap();
    suppress_backfill_worker(&db, name, true);
    db.set_graph_lifecycle_scoped(name, true, true, &scope())
        .unwrap();
    suppress_backfill_worker(&db, name, false);

    let barrier = Arc::clone(&db.maintenance_barrier);
    let held = barrier.write();
    db.start_graph_handle_backfill(name);
    let closing = std::thread::spawn(move || drop(db));
    std::thread::sleep(Duration::from_millis(200));
    assert!(!closing.is_finished(), "close must wait for the backfill");
    drop(held);
    closing.join().unwrap();

    Db::open(&root).unwrap();
}

#[test]
fn graph_backfill_pending_matches_full_scan_across_mutations_and_recovery() {
    let sandbox = TempDir::new().unwrap();
    let root = sandbox.path().join("db");
    let name = "docs";
    let db = Db::open(&root).unwrap();
    let mut config = ls_vec_config(name);
    config.streamer_max_bytes = usize::MAX;
    db.create_collection(config).unwrap();
    // Legacy points before any graph: no resolver, lifecycle disabled.
    db.upsert(
        name,
        (0..5)
            .map(|index| graph_point(&format!("legacy-{index}"), index as f32, "acme"))
            .collect(),
    )
    .unwrap();
    assert!(!assert_parity(&db, name));

    // Enable with the worker held off: every legacy point is unbound.
    suppress_backfill_worker(&db, name, true);
    let enabled = db
        .set_graph_lifecycle_scoped(name, true, true, &scope())
        .unwrap();
    assert!(enabled.backfill_in_progress);
    assert!(assert_parity(&db, name));

    // Upserts into the enabled graph bind immediately; legacy points stay pending.
    db.upsert(
        name,
        vec![
            graph_point("hub", 10.0, "acme"),
            graph_point("leaf", 11.0, "acme"),
        ],
    )
    .unwrap();
    configure_links(&db, name);
    relate(&db, name, "hub", "leaf");
    assert!(assert_parity(&db, name));
    let pending_traversal = traverse(&db, name, "hub", 1);
    assert_eq!(sorted_ids(&pending_traversal), ["leaf"]);
    assert!(
        pending_traversal
            .warnings
            .contains(&GraphWarning::HandleBackfillInProgress)
    );

    // Partial backfill progress keeps the answer pending.
    assign_handles(&db, name, &["legacy-0", "legacy-1"]);
    assert!(assert_parity(&db, name));
    // Deleting an unbound point and a bound point keeps the remainder pending.
    db.delete(name, &["legacy-4".into(), "legacy-0".into()])
        .unwrap();
    assert!(assert_parity(&db, name));
    assign_handles(&db, name, &["legacy-2"]);
    assert!(assert_parity(&db, name));
    // Deleting the last unbound point ends the pending state with no batch.
    db.delete(name, &["legacy-3".into()]).unwrap();
    assert!(!assert_parity(&db, name));
    let ready = traverse(&db, name, "hub", 1);
    assert_eq!(sorted_ids(&ready), sorted_ids(&pending_traversal));
    assert!(ready.warnings.is_empty());

    // Delete + re-insert under the same ID gets a fresh incarnation.
    let old_nid = live_nid(&db, name, "legacy-1").unwrap();
    db.delete(name, &["legacy-1".into()]).unwrap();
    assert!(!assert_parity(&db, name));
    db.upsert(name, vec![graph_point("legacy-1", 1.0, "acme")])
        .unwrap();
    let new_nid = live_nid(&db, name, "legacy-1").unwrap();
    assert_ne!(old_nid, new_nid);
    assert!(!assert_parity(&db, name));

    // WAL replay on restart, then let any resumed worker finish.
    drop(db);
    let db = Db::open(&root).unwrap();
    assert!(!assert_parity(&db, name));
    assert_eq!(live_nid(&db, name, "legacy-1"), Some(new_nid));

    // DROP GRAPH keeps handles; mutations while disabled leave an unbound
    // point (insert) and retire a bound one (delete).
    db.set_graph_lifecycle_scoped(name, false, true, &scope())
        .unwrap();
    assert!(!assert_parity(&db, name));
    db.upsert(name, vec![graph_point("while-disabled", 20.0, "acme")])
        .unwrap();
    db.delete(name, &["legacy-2".into()]).unwrap();
    assert!(!assert_parity(&db, name));
    suppress_backfill_worker(&db, name, true);
    let reenabled = db
        .set_graph_lifecycle_scoped(name, true, true, &scope())
        .unwrap();
    assert!(reenabled.backfill_in_progress);
    assert!(assert_parity(&db, name));

    // Restart while pending: replay reconstructs the same unbound point.
    drop(db);
    let db = Db::open(&root).unwrap();
    assert_parity(&db, name);
    wait_for_graph_backfill(&db, name);
    assert!(!assert_parity(&db, name));
    assert!(live_nid(&db, name, "while-disabled").is_some());
    configure_links(&db, name);
    relate(&db, name, "hub", "leaf");
    let expected = sorted_ids(&traverse(&db, name, "hub", 2));

    // Graph seal publishes the checkpointed resolver; reopen loads it.
    let seal = prepare_forced_graph_vector_seal(&db, &root, name);
    run_segment_seal(&seal).unwrap();
    drop(seal);
    assert!(!assert_parity(&db, name));
    db.upsert(name, vec![graph_point("post-seal", 30.0, "acme")])
        .unwrap();
    db.delete(name, &["legacy-1".into()]).unwrap();
    assert!(!assert_parity(&db, name));
    drop(db);
    let db = Db::open(&root).unwrap();
    assert!(!assert_parity(&db, name));
    assert_eq!(sorted_ids(&traverse(&db, name, "hub", 2)), expected);

    // Compaction rewrites id_index; handles are unchanged.
    db.compact_collection(name).unwrap();
    assert!(!assert_parity(&db, name));

    // Snapshot, diverge, restore.
    let snapshot = sandbox.path().join("snapshot");
    db.snapshot(&snapshot).unwrap();
    db.upsert(name, vec![graph_point("post-snapshot", 40.0, "acme")])
        .unwrap();
    db.delete(name, &["while-disabled".into()]).unwrap();
    assert!(!assert_parity(&db, name));
    db.restore(&snapshot).unwrap();
    assert_parity(&db, name);
    wait_for_graph_backfill(&db, name);
    assert!(!assert_parity(&db, name));
    assert!(live_nid(&db, name, "post-snapshot").is_none());
    assert!(live_nid(&db, name, "while-disabled").is_some());
    assert_eq!(sorted_ids(&traverse(&db, name, "hub", 2)), expected);

    // A finished worker run leaves nothing pending after a final restart.
    finish_backfill(&db, name);
    drop(db);
    let db = Db::open(&root).unwrap();
    assert!(!assert_parity(&db, name));
}
