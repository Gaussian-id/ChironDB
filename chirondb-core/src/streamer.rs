//! Mutable streamer segment (paper §VII.D / LS-Vec rework D1).
//!
//! The streamer is the collection's live, append-only write buffer: the
//! points inserted since the last seal, plus the in-memory index that serves
//! them. It is today's live path (points map + incremental HNSW insert)
//! wrapped in its own struct so it can be capped, frozen, and sealed as a
//! unit — the seal handoff `mem::replace`s the whole streamer, so freezing
//! is O(1) and never clones a point.
//!
//! Phase 1 (multi-segment serving skeleton): pure structural move of
//! `Collection.points` / `Collection.h2qg` / `Collection.named_h2qg` into
//! this struct — no cap, no seal yet. The cap + background seal land in
//! Phase 2.

use std::collections::HashMap;

use crate::Point;
use crate::h2qg::H2qgIndex;

const MEMORY_PRESSURE_SEAL_MIN_BYTES: usize = 64 * 1024 * 1024;

/// The mutable streamer: live points + their in-memory dense indexes.
#[derive(Debug)]
pub struct Streamer {
    /// Full-fidelity live points (vector + payload + named vectors), keyed
    /// by point id. Bounded by the streamer cap from Phase 2 onward.
    pub points: HashMap<String, Point>,
    /// In-memory HNSW over the unnamed vector field. `None` while the
    /// streamer is below `HNSW_THRESHOLD` (flat scan serves it).
    pub hnsw: Option<H2qgIndex>,
    /// Per-named-vector-field in-memory HNSW indexes.
    pub named_hnsw: HashMap<String, H2qgIndex>,
    /// First WAL LSN represented by this streamer's mutations.
    pub base_lsn: u64,
    /// Running logical byte estimate used by the seal threshold.
    vector_bytes: usize,
    /// Live ids whose dense vector changed, keyed to the `replace_seq` of the
    /// latest change. A background graph build re-indexes the ids replaced
    /// after its snapshot; installing a graph clears the record.
    replaced: HashMap<String, u64>,
    replace_seq: u64,
    /// Between [`Self::begin_build`] and [`Self::install_hnsw`].
    building: bool,
}

impl Streamer {
    pub fn new() -> Self {
        Self::with_base_lsn(0)
    }

    pub fn with_base_lsn(base_lsn: u64) -> Self {
        Self {
            points: HashMap::new(),
            hnsw: None,
            named_hnsw: HashMap::new(),
            base_lsn,
            vector_bytes: 0,
            replaced: HashMap::new(),
            replace_seq: 0,
            building: false,
        }
    }

    pub fn insert(&mut self, point: Point) -> Option<Point> {
        let new_bytes = point_bytes(&point);
        let old = self.points.insert(point.id.clone(), point);
        self.vector_bytes = self
            .vector_bytes
            .saturating_add(new_bytes)
            .saturating_sub(old.as_ref().map(point_bytes).unwrap_or(0));
        if let Some(old) = &old
            && self.points[&old.id].vector != old.vector
        {
            self.replace_seq += 1;
            self.replaced.insert(old.id.clone(), self.replace_seq);
            // The graph traverses its own copy of the old vector. Un-indexing
            // the id makes the upsert paths add a fresh node (the old one stays
            // a ghost, as after a delete) and lets exact backfill cover it.
            if let Some(hnsw) = self.hnsw.as_mut() {
                hnsw.remove_from_indexed(&old.id);
            }
        }
        old
    }

    pub fn remove(&mut self, id: &str) -> Option<Point> {
        let old = self.points.remove(id);
        if self.building && old.is_some() {
            self.replace_seq += 1;
            self.replaced.insert(id.to_string(), self.replace_seq);
        } else {
            self.replaced.remove(id);
        }
        self.vector_bytes = self
            .vector_bytes
            .saturating_sub(old.as_ref().map(point_bytes).unwrap_or(0));
        old
    }

    pub fn take_points(&mut self) -> HashMap<String, Point> {
        self.vector_bytes = 0;
        self.replaced.clear();
        std::mem::take(&mut self.points)
    }

    /// Sequence of the latest vector replacement; a graph build snapshots it
    /// together with the points it builds from.
    pub fn replace_seq(&self) -> u64 {
        self.replace_seq
    }

    /// A graph build is about to snapshot the points: from now on a removed id
    /// is recorded too, so a point created again under it is indexed again.
    pub fn begin_build(&mut self) {
        self.building = true;
    }

    /// A failed seal gives this streamer the generation of `frozen` back, and
    /// with it a build that may still run: it must index `changed` again, and
    /// everything `frozen` had recorded.
    pub fn rejoin(&mut self, frozen: &Self, changed: Vec<String>) {
        self.base_lsn = frozen.base_lsn;
        self.building = true;
        self.replace_seq = self.replace_seq.max(frozen.replace_seq) + 1;
        for id in changed.into_iter().chain(frozen.replaced.keys().cloned()) {
            self.replaced.insert(id, self.replace_seq);
        }
    }

    /// True when `id`'s vector changed after the snapshot taken at `seq`.
    pub fn replaced_after(&self, id: &str, seq: u64) -> bool {
        self.replaced.get(id).is_some_and(|&changed| changed > seq)
    }

    /// Every id for which [`Self::replaced_after`] is true.
    pub(crate) fn all_replaced_after(&self, seq: u64) -> impl Iterator<Item = &String> {
        let changed = self.replaced.iter().filter(move |entry| *entry.1 > seq);
        changed.map(|(id, _)| id)
    }

    /// Install a graph that already covers every current vector.
    pub fn install_hnsw(&mut self, hnsw: H2qgIndex) {
        self.replaced.clear();
        self.building = false;
        self.hnsw = Some(hnsw);
    }

    /// Replaced and deleted vectors stay in the graph as ghost nodes. Once
    /// they outnumber the live nodes they crowd the search beam, so the graph
    /// must be rebuilt from the live points.
    pub fn hnsw_needs_rebuild(&self) -> bool {
        self.hnsw
            .as_ref()
            .is_some_and(|hnsw| hnsw.is_hnsw() && hnsw.cells() > 2 * hnsw.indexed_points())
    }

    pub fn estimated_bytes(&self) -> usize {
        self.vector_bytes
    }

    pub fn should_seal(&self, max_bytes: usize) -> bool {
        self.vector_bytes >= max_bytes
            || (self.vector_bytes >= MEMORY_PRESSURE_SEAL_MIN_BYTES && memory_pressure())
    }

    pub fn refresh_point_bytes(&mut self, old_bytes: usize, id: &str) {
        let new_bytes = self.points.get(id).map(point_bytes).unwrap_or(0);
        self.vector_bytes = self
            .vector_bytes
            .saturating_add(new_bytes)
            .saturating_sub(old_bytes);
    }
}

fn under_memory_pressure(used: u64, limit: u64, file_cache: impl FnOnce() -> u64) -> bool {
    let short = |used: u64| limit > 0 && used.saturating_mul(4) >= limit.saturating_mul(3);
    short(used) && short(used.saturating_sub(file_cache()))
}

pub(crate) fn memory_pressure() -> bool {
    crate::resource_profile::cgroup_memory_usage_and_limit().is_some_and(|(used, limit)| {
        under_memory_pressure(
            used,
            limit,
            crate::resource_profile::cgroup_file_cache_bytes,
        )
    })
}

pub(crate) fn point_bytes(point: &Point) -> usize {
    point.id.len()
        + point.vector.len() * std::mem::size_of::<f32>()
        + point
            .vectors
            .iter()
            .map(|(name, vector)| name.len() + vector.len() * std::mem::size_of::<f32>())
            .sum::<usize>()
        + point
            .sparse_vector
            .as_ref()
            .map(|vector| {
                vector.indices.len() * std::mem::size_of::<u32>()
                    + vector.values.len() * std::mem::size_of::<f32>()
            })
            .unwrap_or(0)
        + json_bytes(&point.payload)
}

fn json_bytes(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Null => 0,
        serde_json::Value::Bool(_) => 1,
        serde_json::Value::Number(_) => 8,
        serde_json::Value::String(value) => value.len(),
        serde_json::Value::Array(values) => values.iter().map(json_bytes).sum(),
        serde_json::Value::Object(values) => values
            .iter()
            .map(|(key, value)| key.len() + json_bytes(value))
            .sum(),
    }
}

impl Default for Streamer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{H2qgIndex, Streamer, under_memory_pressure};
    use crate::Point;

    fn point(id: &str, dim: usize, payload: serde_json::Value) -> Point {
        Point {
            id: id.to_string(),
            vector: vec![1.0; dim],
            vectors: Default::default(),
            sparse_vector: None,
            payload,
        }
    }

    #[test]
    fn accounting_tracks_insert_replace_remove_and_take() {
        let mut streamer = Streamer::with_base_lsn(42);
        streamer.insert(point("a", 4, json!({"x": "one"})));
        let first = streamer.estimated_bytes();
        assert!(first >= 16);
        assert_eq!(streamer.base_lsn, 42);

        streamer.insert(point("a", 8, json!({"x": "two"})));
        assert!(streamer.estimated_bytes() > first);
        let max = streamer.estimated_bytes();
        assert!(streamer.should_seal(max));

        streamer.remove("a");
        assert_eq!(streamer.estimated_bytes(), 0);
        streamer.insert(point("b", 2, json!(null)));
        assert_eq!(streamer.take_points().len(), 1);
        assert_eq!(streamer.estimated_bytes(), 0);
    }

    #[test]
    fn only_vector_changes_are_recorded_for_reindexing() {
        let mut streamer = Streamer::new();
        streamer.insert(point("a", 4, json!({"x": "one"})));
        streamer.insert(point("a", 4, json!({"x": "two"})));
        assert_eq!(streamer.replace_seq(), 0, "payload-only overwrite");

        let mut moved = point("a", 4, json!(null));
        moved.vector[0] = 2.0;
        streamer.insert(moved);
        assert_eq!(streamer.replace_seq(), 1);
        assert!(streamer.replaced_after("a", 0));
        assert!(!streamer.replaced_after("a", 1));

        streamer.remove("a");
        assert!(!streamer.replaced_after("a", 0), "no build needs it");
    }

    #[test]
    fn a_point_created_again_during_a_build_is_recorded_for_reindexing() {
        let mut streamer = Streamer::new();
        streamer.insert(point("a", 4, json!(null)));
        streamer.begin_build();
        let snapshot = streamer.replace_seq();
        streamer.remove("a");
        streamer.insert(point("a", 4, json!(null)));
        assert!(streamer.replaced_after("a", snapshot));

        // Without a build nothing is kept, or endless deletes would fill memory.
        let graph = H2qgIndex::build(&[point("a", 4, json!(null))], 4, crate::DistanceMetric::L2);
        streamer.install_hnsw(graph);
        streamer.remove("a");
        assert!(streamer.replaced.is_empty());
    }

    #[test]
    fn byte_cap_seals_at_boundary_not_before() {
        let mut streamer = Streamer::new();
        streamer.insert(point("a", 4, json!(null)));
        let boundary = streamer.estimated_bytes();

        assert!(!streamer.should_seal(boundary + 1));
        assert!(streamer.should_seal(boundary));
    }

    #[test]
    fn memory_pressure_starts_at_three_quarters_of_cgroup_limit() {
        let gib = 1024_u64 * 1024 * 1024;
        assert!(!under_memory_pressure(4 * gib, 6 * gib, || 0));
        assert!(under_memory_pressure(9 * gib / 2, 6 * gib, || 0));
        assert!(under_memory_pressure(5 * gib, 6 * gib, || 0));
        assert!(!under_memory_pressure(1, 0, || 0));
    }

    #[test]
    fn page_cache_is_not_memory_pressure() {
        let gib = 1024_u64 * 1024 * 1024;
        assert!(!under_memory_pressure(6 * gib, 6 * gib, || 5 * gib));
        assert!(under_memory_pressure(6 * gib, 6 * gib, || gib));
    }
}
