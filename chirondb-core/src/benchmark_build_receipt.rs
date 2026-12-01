//! Ephemeral construction evidence for explicitly armed mutable H2QG builds.
//! No persisted state, graph traversal on observation, or public response fields.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sha2::{Digest, Sha256};

static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug)]
enum AppendPhase {
    OffLock,
    Locked,
    Live,
}

#[derive(Clone, Debug)]
pub(crate) struct BuildReceipt {
    attempt: u64,
    streamer_base_lsn: u64,
    snapshot_input_count: usize,
    snapshot_graph_nodes: usize,
    snapshot_order: String,
    snapshot_levels: String,
    order: Sha256,
    levels: Sha256,
    recorded_nodes: usize,
    off_lock: usize,
    locked: usize,
    live: usize,
    installed: Option<usize>,
    installed_unique: Option<usize>,
    phase: AppendPhase,
    unavailable: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ReceiptSnapshot {
    pub schema: &'static str,
    pub tier: &'static str,
    pub pid: u32,
    pub build_attempt: u64,
    pub streamer_base_lsn: u64,
    /// Hash/count continuity only; does not certify readiness, current visible
    /// corpus identity, vector validity, or successful graph installation.
    pub available: bool,
    pub unavailable_reason: Option<&'static str>,
    pub snapshot_input_count: usize,
    pub snapshot_graph_nodes: usize,
    pub snapshot_order_sha256: String,
    pub snapshot_level_assignment_sha256: String,
    pub off_lock_catchup_insertions: usize,
    pub locked_catchup_insertions: usize,
    pub installed_graph_nodes: Option<usize>,
    pub installed_unique_indexed_points: Option<usize>,
    pub post_install_insertions: usize,
    pub recorded_graph_nodes: usize,
    pub current_graph_nodes: usize,
    pub current_unique_indexed_points: usize,
    pub current_order_sha256: Option<String>,
    pub current_level_assignment_sha256: Option<String>,
}

/// Counts of the selected storage state, not a vector/ID identity proof.
/// Capture uses only map lengths and O(selected segments) empty checks. In
/// particular, RoaringBitmap::len() is deliberately avoided under the guard.
#[derive(Debug, Serialize)]
pub(crate) struct StorageSnapshot {
    pub schema: &'static str,
    pub pid: u32,
    pub overlay_generation: u64,
    pub overlay_version: u64,
    pub streamer_base_lsn: u64,
    pub mutable_points: usize,
    pub sealing_base_lsn: Option<u64>,
    pub sealing_points: usize,
    pub sealing_in_progress: bool,
    pub unique_id_index_points: usize,
    pub public_indexed_points: usize,
    pub public_total_points: usize,
    pub build_in_flight: bool,
    pub selected_segments: Vec<SelectedSegmentStorage>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SelectedSegmentStorage {
    pub id: String,
    pub stored_points: usize,
    pub compatibility_tombstones: usize,
    pub ordinal_tombstones_empty: bool,
    pub overlay_tombstones_empty: bool,
    /// Some(0) proves all three representations empty. A nonempty bitmap
    /// returns None rather than scanning cardinality or inventing a union.
    pub canonical_tombstone_count: Option<usize>,
}

impl StorageSnapshot {
    pub(crate) fn capture(
        streamer: &crate::streamer::Streamer,
        sealing: Option<&crate::streamer::Streamer>,
        searchers: &[crate::searcher::SegmentSearcher],
        overlay: &crate::overlay::OverlaySet,
        unique_id_index_points: usize,
        status: &crate::model::IndexStatusResponse,
    ) -> Self {
        Self {
            schema: "chirondb-storage-layout-receipt-v1",
            pid: std::process::id(),
            overlay_generation: overlay.generation(),
            overlay_version: overlay.version(),
            streamer_base_lsn: streamer.base_lsn,
            mutable_points: streamer.points.len(),
            sealing_base_lsn: sealing.map(|streamer| streamer.base_lsn),
            sealing_points: sealing.map_or(0, |streamer| streamer.points.len()),
            sealing_in_progress: sealing.is_some(),
            unique_id_index_points,
            public_indexed_points: status.indexed_points,
            public_total_points: status.total_points,
            build_in_flight: status.build_in_flight,
            selected_segments: searchers
                .iter()
                .map(|searcher| {
                    let compatibility_tombstones = searcher.tombstones.len();
                    let ordinal_tombstones_empty = searcher.tombstone_ordinals.is_empty();
                    let overlay_tombstones_empty = overlay
                        .point_tombstones()
                        .bitmap(&searcher.id)
                        .is_none_or(roaring::RoaringBitmap::is_empty);
                    SelectedSegmentStorage {
                        id: searcher.id.clone(),
                        stored_points: searcher.store.len(),
                        compatibility_tombstones,
                        ordinal_tombstones_empty,
                        overlay_tombstones_empty,
                        canonical_tombstone_count: (compatibility_tombstones == 0
                            && ordinal_tombstones_empty
                            && overlay_tombstones_empty)
                            .then_some(0),
                    }
                })
                .collect(),
        }
    }
}

fn hex(hash: &Sha256) -> String {
    hash.clone()
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn append(order: &mut Sha256, levels: &mut Sha256, id: &str, layer_count: usize) {
    let length = (id.len() as u64).to_le_bytes();
    order.update(length);
    order.update(id.as_bytes());
    levels.update(length);
    levels.update(id.as_bytes());
    levels.update((layer_count as u64).to_le_bytes());
}

impl BuildReceipt {
    /// Caller guarantees this initial pass occurs outside collection guards.
    pub(crate) fn new<'a>(
        streamer_base_lsn: u64,
        snapshot_input_count: usize,
        unique_points: usize,
        nodes: impl Iterator<Item = (&'a str, usize)>,
    ) -> Self {
        let mut order = Sha256::new();
        let mut levels = Sha256::new();
        levels.update(b"h2qg-levels-v1");
        let mut count = 0;
        for (id, layer_count) in nodes {
            append(&mut order, &mut levels, id, layer_count);
            count += 1;
        }
        Self {
            attempt: NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed),
            streamer_base_lsn,
            snapshot_input_count,
            snapshot_graph_nodes: count,
            snapshot_order: hex(&order),
            snapshot_levels: hex(&levels),
            order,
            levels,
            recorded_nodes: count,
            off_lock: 0,
            locked: 0,
            live: 0,
            installed: None,
            installed_unique: None,
            phase: AppendPhase::OffLock,
            unavailable: (count != unique_points).then_some("initial_duplicate_graph_ids"),
        }
    }

    /// Called only after graph insertion succeeds. Unexpected duplicate graph
    /// appends preserve the last valid hashes/counters and withdraw authority.
    pub(crate) fn inserted(
        &mut self,
        id: &str,
        layer_count: usize,
        is_new_id: bool,
        graph_nodes: usize,
        unique_points: usize,
    ) {
        if self.unavailable.is_some() {
            return;
        }
        if !is_new_id {
            self.unavailable = Some("duplicate_graph_append");
            return;
        }
        if graph_nodes != self.recorded_nodes + 1 || unique_points != graph_nodes {
            self.unavailable = Some("graph_count_discontinuity");
            return;
        }
        append(&mut self.order, &mut self.levels, id, layer_count);
        self.recorded_nodes += 1;
        match self.phase {
            AppendPhase::OffLock => self.off_lock += 1,
            AppendPhase::Locked => self.locked += 1,
            AppendPhase::Live => self.live += 1,
        }
    }

    pub(crate) fn enter_locked_tail(&mut self) {
        self.phase = AppendPhase::Locked;
    }

    pub(crate) fn installed(&mut self, graph_nodes: usize, unique_points: usize) {
        self.installed = Some(graph_nodes);
        self.installed_unique = Some(unique_points);
        self.phase = AppendPhase::Live;
    }

    pub(crate) fn snapshot(&self, graph_nodes: usize, unique_points: usize) -> ReceiptSnapshot {
        let reason = self.unavailable.or_else(|| {
            (graph_nodes != self.recorded_nodes || unique_points != graph_nodes)
                .then_some("observed_graph_count_mismatch")
        });
        ReceiptSnapshot {
            schema: "chirondb-mutable-h2qg-build-receipt-v1",
            tier: "mutable_h2qg",
            pid: std::process::id(),
            build_attempt: self.attempt,
            streamer_base_lsn: self.streamer_base_lsn,
            available: reason.is_none(),
            unavailable_reason: reason,
            snapshot_input_count: self.snapshot_input_count,
            snapshot_graph_nodes: self.snapshot_graph_nodes,
            snapshot_order_sha256: self.snapshot_order.clone(),
            snapshot_level_assignment_sha256: self.snapshot_levels.clone(),
            off_lock_catchup_insertions: self.off_lock,
            locked_catchup_insertions: self.locked,
            installed_graph_nodes: self.installed,
            installed_unique_indexed_points: self.installed_unique,
            post_install_insertions: self.live,
            recorded_graph_nodes: self.recorded_nodes,
            current_graph_nodes: graph_nodes,
            current_unique_indexed_points: unique_points,
            current_order_sha256: reason.is_none().then(|| hex(&self.order)),
            current_level_assignment_sha256: reason.is_none().then(|| hex(&self.levels)),
        }
    }
}

/// Call only after releasing collection guards. Missing evidence remains null.
pub(crate) fn emit(event: &'static str, collection: &str, receipt: Option<&ReceiptSnapshot>) {
    if let Ok(receipt_json) = serde_json::to_string(&receipt) {
        tracing::info!(target: "chirondb::benchmark", event, collection,
            receipt = %receipt_json, "mutable H2QG construction receipt");
    }
}

/// Both snapshots were captured under the same existing collection read guard;
/// serialization and logging occur only after that guard has been released.
pub(crate) fn emit_status(
    collection: &str,
    receipt: Option<&ReceiptSnapshot>,
    storage: &StorageSnapshot,
) {
    if let (Ok(receipt_json), Ok(storage_json)) = (
        serde_json::to_string(&receipt),
        serde_json::to_string(storage),
    ) {
        tracing::info!(target: "chirondb::benchmark", event = "status_observation", collection,
            receipt = %receipt_json, storage = %storage_json, "mutable H2QG construction receipt");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_receipt_distinguishes_empty_live_mixed_sealed_and_unavailable_tombstones() {
        use std::collections::{HashMap, HashSet};

        use crate::overlay::{OverlayOpenMode, OverlayStore};
        use crate::searcher::{SegmentIndex, SegmentSearcher, SegmentStore};
        use crate::streamer::Streamer;

        let point = |id: &str| crate::Point {
            id: id.to_owned(),
            vector: vec![1.0, 0.0],
            vectors: HashMap::new(),
            sparse_vector: None,
            payload: serde_json::json!({}),
        };
        let temp = tempfile::tempdir().unwrap();
        let installed = HashSet::from(["s1".to_string()]);
        let overlay = OverlayStore::open(
            temp.path(),
            7,
            &installed,
            crate::ordinal::SegmentOrdinalSet::new(),
            OverlayOpenMode::Recover,
        )
        .unwrap();
        let status = crate::model::IndexStatusResponse {
            build_in_flight: false,
            indexed_points: 0,
            total_points: 0,
        };
        let mut live = Streamer::with_base_lsn(12);
        let empty = StorageSnapshot::capture(&live, None, &[], overlay.current_ref(), 0, &status);
        assert_eq!(empty.mutable_points, 0);
        assert_eq!(empty.sealing_points, 0);
        assert!(!empty.sealing_in_progress);
        assert!(empty.selected_segments.is_empty());
        live.insert(point("live"));
        let live_only =
            StorageSnapshot::capture(&live, None, &[], overlay.current_ref(), 1, &status);
        assert_eq!(live_only.mutable_points, 1);
        assert_eq!(live_only.unique_id_index_points, 1);
        assert_eq!(live_only.streamer_base_lsn, 12);

        let mut frozen = Streamer::with_base_lsn(11);
        frozen.insert(point("frozen"));
        let mut selected = vec![SegmentSearcher {
            id: "s1".to_string(),
            dir: temp.path().join("s1"),
            index: SegmentIndex::None,
            named_index: HashMap::new(),
            store: SegmentStore::Heap(HashMap::from([("sealed".to_string(), point("sealed"))])),
            ordinal_payload_index: None,
            tombstones: HashSet::new(),
            tombstone_ordinals: roaring::RoaringBitmap::new(),
        }];
        let mixed = StorageSnapshot::capture(
            &live,
            Some(&frozen),
            &selected,
            overlay.current_ref(),
            3,
            &status,
        );
        assert_eq!(mixed.mutable_points, 1);
        assert_eq!(mixed.sealing_points, 1);
        assert!(mixed.sealing_in_progress);
        assert_eq!(mixed.sealing_base_lsn, Some(11));
        assert_eq!(mixed.selected_segments[0].stored_points, 1);
        assert_eq!(mixed.selected_segments[0].id, "s1");
        assert_eq!(
            mixed.selected_segments[0].canonical_tombstone_count,
            Some(0)
        );
        let sealed = StorageSnapshot::capture(
            &Streamer::new(),
            None,
            &selected,
            overlay.current_ref(),
            1,
            &status,
        );
        assert_eq!(sealed.mutable_points + sealed.sealing_points, 0);
        assert_eq!(sealed.selected_segments[0].stored_points, 1);
        assert_eq!(sealed.overlay_generation, 7);

        selected[0].tombstones.insert("sealed".to_string());
        let compatibility =
            StorageSnapshot::capture(&live, None, &selected, overlay.current_ref(), 1, &status);
        assert_eq!(
            compatibility.selected_segments[0].compatibility_tombstones,
            1
        );
        assert_eq!(
            compatibility.selected_segments[0].canonical_tombstone_count,
            None
        );
        selected[0].tombstones.clear();
        selected[0].tombstone_ordinals.insert(0);
        let ordinal =
            StorageSnapshot::capture(&live, None, &selected, overlay.current_ref(), 1, &status);
        assert!(!ordinal.selected_segments[0].ordinal_tombstones_empty);
        assert_eq!(ordinal.selected_segments[0].canonical_tombstone_count, None);
        selected[0].tombstone_ordinals.clear();
        let temp_overlay = tempfile::tempdir().unwrap();
        let mut tombstones = crate::ordinal::SegmentOrdinalSet::new();
        tombstones.insert("s1", 0);
        let overlay = OverlayStore::open(
            temp_overlay.path(),
            8,
            &installed,
            tombstones,
            OverlayOpenMode::Recover,
        )
        .unwrap();
        let hidden =
            StorageSnapshot::capture(&live, None, &selected, overlay.current_ref(), 1, &status);
        assert!(!hidden.selected_segments[0].overlay_tombstones_empty);
        assert_eq!(hidden.selected_segments[0].canonical_tombstone_count, None);
        let json = serde_json::to_value(&hidden).unwrap();
        assert!(json["selected_segments"][0]["canonical_tombstone_count"].is_null());
    }

    #[test]
    fn receipt_tracks_each_phase_and_matches_independent_hash_encoding() {
        let mut receipt = BuildReceipt::new(17, 2, 2, [("10", 1), ("2", 2)].into_iter());
        receipt.inserted("3", 1, true, 3, 3);
        receipt.enter_locked_tail();
        receipt.inserted("4", 3, true, 4, 4);
        receipt.installed(4, 4);
        receipt.inserted("5", 1, true, 5, 5);
        let snapshot = receipt.snapshot(5, 5);
        let mut order = Sha256::new();
        let mut levels = Sha256::new();
        levels.update(b"h2qg-levels-v1");
        for (id, layers) in [("10", 1_u64), ("2", 2), ("3", 1), ("4", 3), ("5", 1)] {
            order.update((id.len() as u64).to_le_bytes());
            order.update(id.as_bytes());
            levels.update((id.len() as u64).to_le_bytes());
            levels.update(id.as_bytes());
            levels.update(layers.to_le_bytes());
        }
        assert_eq!(snapshot.current_order_sha256, Some(hex(&order)));
        assert_eq!(snapshot.current_level_assignment_sha256, Some(hex(&levels)));
        assert_eq!(snapshot.off_lock_catchup_insertions, 1);
        assert_eq!(snapshot.locked_catchup_insertions, 1);
        assert_eq!(snapshot.post_install_insertions, 1);
        assert_eq!(snapshot.installed_graph_nodes, Some(4));
        assert_eq!(snapshot.recorded_graph_nodes, 5);
        assert!(snapshot.available);
    }

    #[test]
    fn duplicate_append_withdraws_evidence_without_advancing_hashes_or_counts() {
        let mut receipt = BuildReceipt::new(0, 1, 1, [("same", 1)].into_iter());
        let before = hex(&receipt.order);
        receipt.inserted("same", 2, false, 2, 1);
        let snapshot = receipt.snapshot(2, 1);
        assert_eq!(hex(&receipt.order), before);
        assert_eq!(snapshot.recorded_graph_nodes, 1);
        assert_eq!(snapshot.off_lock_catchup_insertions, 0);
        assert!(!snapshot.available);
        assert_eq!(snapshot.unavailable_reason, Some("duplicate_graph_append"));
        assert!(snapshot.current_order_sha256.is_none());
    }

    #[test]
    fn new_attempts_and_unobserved_changes_cannot_reuse_valid_evidence() {
        let first = BuildReceipt::new(9, 1, 1, [("a", 1)].into_iter());
        let second = BuildReceipt::new(9, 1, 1, [("a", 1)].into_iter());
        assert_ne!(
            first.snapshot(1, 1).build_attempt,
            second.snapshot(1, 1).build_attempt
        );
        let mismatch = first.snapshot(2, 2);
        assert!(!mismatch.available);
        assert_eq!(
            mismatch.unavailable_reason,
            Some("observed_graph_count_mismatch")
        );
        assert!(mismatch.current_order_sha256.is_none());
        assert_eq!(mismatch.installed_graph_nodes, None);
    }
}
