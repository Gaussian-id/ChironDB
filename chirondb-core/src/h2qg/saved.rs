//! The live graph as an optional file, so a restart loads it instead of
//! building it again.
//!
//! The file is a cache and is never trusted about the data: every node carries
//! its id and vector, and only nodes whose vector equals the live point's count
//! as indexed; the remaining nodes stay ghosts that only route. The caller adds
//! the other live points as unlinked nodes, which searches scan, and links them
//! while the graph is in use.

use std::{cell::Cell, ops::Range};

use super::*;
use crate::encryption::{FileType, PersistentFile, atomic_write_persistent_stream_as};
use crate::fs_util::Durability;

/// Inside the collection's own directory, so dropping it drops the graph.
pub(crate) const DIRECTORY: &str = "live-graph";
const SAVED_MAGIC: &[u8; 8] = b"CHLIVEG1";
const BUFFER_BYTES: usize = 256 * 1024;
/// A save leaves at least this much disk space for the database's own files.
const DISK_RESERVE_BYTES: u64 = 1 << 30;
/// A failed save is not tried again before this: the disk may still be full.
const RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(600);
/// Nodes read or checked under one hold of the collection lock.
pub(crate) const CHUNK_NODES: usize = 4096;

/// What the last save covered; it belongs to one graph and dies with it.
#[derive(Clone, Copy, Debug)]
pub(super) struct SaveState {
    /// Distinguishes this graph from one installed in its place.
    graph: u64,
    saved_nodes: usize,
    seen_nodes: usize,
    failed_at: Option<std::time::Instant>,
}

/// Unknown free space does not stop a save; the write itself then fails.
fn leaves_reserve(available: Option<u64>, len: u64) -> bool {
    available.is_none_or(|free| free >= len.saturating_add(DISK_RESERVE_BYTES))
}

impl SaveState {
    pub(super) fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            graph: NEXT.fetch_add(1, Ordering::Relaxed),
            saved_nodes: 0,
            seen_nodes: 0,
            failed_at: None,
        }
    }
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct SavedHeader {
    vector_dim: usize,
    metric: DistanceMetric,
    m: usize,
    ef_construction: usize,
    entry_point: Option<usize>,
    max_layer: usize,
    nodes: usize,
    entry_candidates: Vec<usize>,
}

/// Magic, header, ids and links, then the vectors, then a CRC-32 of it all.
/// `fill` appends the next vectors to an empty buffer, or nothing at the end.
struct GraphStream<F> {
    fill: F,
    buffer: Vec<u8>,
    position: usize,
    crc: Option<crc32fast::Hasher>,
}

impl<F: FnMut(&mut Vec<u8>) -> std::io::Result<()>> Read for GraphStream<F> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.position == self.buffer.len() {
            if let Some(crc) = &mut self.crc {
                crc.update(&self.buffer);
                self.buffer.clear();
                self.position = 0;
                (self.fill)(&mut self.buffer)?;
            } else {
                return Ok(0);
            }
            if self.buffer.is_empty()
                && let Some(crc) = self.crc.take()
            {
                self.buffer.extend_from_slice(&crc.finalize().to_le_bytes());
            }
        }
        let take = out.len().min(self.buffer.len() - self.position);
        out[..take].copy_from_slice(&self.buffer[self.position..self.position + take]);
        self.position += take;
        Ok(take)
    }
}

/// Reads the body once and keeps the checksum of what it consumed.
struct GraphReader<R> {
    input: R,
    crc: crc32fast::Hasher,
    remaining: usize,
}

impl<R: Read> GraphReader<R> {
    /// `len` is checked against the file before anything is allocated for it.
    fn bytes(&mut self, len: usize, into: &mut Vec<u8>) -> std::io::Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(len)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        into.resize(len, 0);
        self.input.read_exact(into)?;
        self.crc.update(into);
        Ok(())
    }

    fn u32(&mut self, scratch: &mut Vec<u8>) -> std::io::Result<usize> {
        self.bytes(4, scratch)?;
        Ok(u32::from_le_bytes(scratch[..4].try_into().expect("four bytes")) as usize)
    }
}

impl HnswGraph {
    /// Ids and links of `range`. Links to nodes added after the save started
    /// are left out, so the file never points past its own nodes.
    fn encode_links(&self, range: Range<usize>, nodes: usize, out: &mut Vec<u8>) {
        for index in range {
            let id = self.node_ids[index].as_bytes();
            out.extend_from_slice(&(id.len() as u32).to_le_bytes());
            out.extend_from_slice(id);
            let layers = &self.nodes[index].connections;
            out.push(layers.len() as u8);
            for layer in layers {
                let links = || layer.iter().filter(|&&neighbor| neighbor < nodes);
                out.extend_from_slice(&(links().count() as u32).to_le_bytes());
                for &neighbor in links() {
                    out.extend_from_slice(&(neighbor as u32).to_le_bytes());
                }
            }
        }
    }

    /// The links that [`Self::apply_insert`] would give the stored `node`.
    fn plan_links(&self, node: usize) -> Result<LinkPlan> {
        let level = self.nodes[node].connections.len() - 1;
        let found = self.plan_insert_at_level(&self.full_vec(node)?, level)?;
        let mut layers = Vec::with_capacity(found.layer_candidates.len());
        for (layer, candidates) in found.layer_candidates {
            let own =
                self.select_diverse_neighbors(&candidates, self.new_connection_limit(layer))?;
            let mut back = Vec::with_capacity(own.len());
            for &neighbor in &own {
                let before = self.nodes[neighbor].connections[layer].clone();
                let after = self.linked_back(neighbor, layer, &before, node)?;
                back.push((neighbor, before, after));
            }
            layers.push((layer, own, back));
        }
        Ok(LinkPlan { node, layers })
    }

    /// `links` of `neighbor` with one to `node`, pruned when they overflow.
    fn linked_back(
        &self,
        neighbor: usize,
        layer: usize,
        links: &[usize],
        node: usize,
    ) -> Result<Vec<usize>> {
        let mut links = links.to_vec();
        links.push(node);
        let most = if layer == 0 { self.m0 } else { self.m };
        if links.len() <= most {
            return Ok(links);
        }
        let mut with_dist = links
            .into_iter()
            .map(|other| Ok((self.dist_between(neighbor, other)?, other)))
            .collect::<Result<Vec<_>>>()?;
        with_dist.sort_by(|a, b| a.0.total_cmp(&b.0));
        self.select_diverse_neighbors(&with_dist, most)
    }

    fn link(&mut self, plan: LinkPlan) -> Result<()> {
        let LinkPlan { node, layers } = plan;
        for (layer, own, back) in layers {
            self.nodes[node].connections[layer] = own;
            for (neighbor, before, after) in back {
                let now = &self.nodes[neighbor].connections[layer];
                // Another node was linked to this neighbour since the plan.
                let after = if *now == before {
                    after
                } else {
                    self.linked_back(neighbor, layer, now, node)?
                };
                self.nodes[neighbor].connections[layer] = after;
            }
        }
        let level = self.nodes[node].connections.len() - 1;
        if level > self.max_layer {
            self.entry_point = Some(node);
            self.max_layer = level;
        }
        self.unlinked.start = node + 1;
        Ok(())
    }
}

/// A neighbour with its links before and after the one back to the new node.
type BackLink = (usize, Vec<usize>, Vec<usize>);

/// One node to link: per layer its own links and those back to it.
pub(crate) struct LinkPlan {
    node: usize,
    layers: Vec<(usize, Vec<usize>, Vec<BackLink>)>,
}

impl H2qgIndex {
    fn savable_graph(&self) -> Option<&HnswGraph> {
        self.payload.hnsw.as_ref().filter(|graph| {
            graph.sq8.is_none()
                && graph.paged_vecs.is_none()
                && graph.vectors.len() == graph.nodes.len()
                && !graph.nodes.is_empty()
                && graph.unlinked.is_empty()
                && u32::try_from(graph.nodes.len()).is_ok()
        })
    }

    /// Asked once per save interval. A growing graph is saved again when a
    /// quarter is new, which bounds the bytes written during a long load; one
    /// that did not grow since the last call when a twentieth is new. The next
    /// restart indexes whatever is newer than the file.
    pub(crate) fn save_due(&mut self) -> bool {
        let Some(nodes) = self.savable_graph().map(|graph| graph.nodes.len()) else {
            return false;
        };
        if (self.save_state.failed_at).is_some_and(|at| at.elapsed() < RETRY_AFTER) {
            return false;
        }
        let at_rest = nodes == self.save_state.seen_nodes;
        self.save_state.seen_nodes = nodes;
        let saved = self.save_state.saved_nodes;
        let new = nodes.saturating_sub(saved);
        new > 0 && (new >= saved / 4 || (at_rest && new >= saved / 20))
    }

    pub(crate) fn mark_saved(&mut self, saved: SavedGraph) {
        if self.save_state.graph == saved.graph {
            self.save_state.saved_nodes = saved.nodes;
        }
    }

    pub(crate) fn save_failed(&mut self) {
        self.save_state.failed_at = Some(std::time::Instant::now());
    }

    /// Writes the graph that `source` shows to `path`, replacing an older file
    /// only when complete. `source` runs its argument on the current graph, or
    /// returns `false` to end the save; it is called once per
    /// [`CHUNK_NODES`], so a lock it takes is held briefly. Nodes are only
    /// ever appended, and a link that changes between two calls is still a
    /// valid link. Returns `None` when the save ended early.
    pub(crate) fn save_live(
        path: &Path,
        source: impl Fn(&mut dyn FnMut(&H2qgIndex)) -> bool,
    ) -> Result<Option<SavedGraph>> {
        let mut start = None;
        if !source(&mut |index| {
            start = index.savable_graph().map(|graph| {
                let header = SavedHeader {
                    vector_dim: index.payload.vector_dim,
                    metric: index.payload.metric,
                    m: graph.m,
                    ef_construction: graph.ef_construction,
                    entry_point: graph.entry_point,
                    max_layer: graph.max_layer,
                    nodes: graph.nodes.len(),
                    entry_candidates: graph.entry_candidates.clone(),
                };
                (index.save_state.graph, header)
            });
        }) {
            return Ok(None);
        }
        let Some((id, header)) = start else {
            return Ok(None);
        };
        let ended = Cell::new(false);
        let read = |visit: &mut dyn FnMut(&HnswGraph)| {
            let mut found = false;
            let running = source(&mut |index| {
                if index.save_state.graph == id
                    && let Some(graph) = index.savable_graph()
                {
                    found = true;
                    visit(graph);
                }
            });
            ended.set(!(running && found));
            running && found
        };
        let nodes = header.nodes;
        let encoded = serde_json::to_vec(&header)?;
        let mut buffer = Vec::with_capacity(encoded.len() + nodes * 24);
        buffer.extend_from_slice(SAVED_MAGIC);
        buffer.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        buffer.extend_from_slice(&encoded);
        // The links go through memory because the writer needs the exact length
        // first; the much larger vectors are streamed.
        let mut chunk = Vec::new();
        for first in (0..nodes).step_by(CHUNK_NODES) {
            let range = first..nodes.min(first + CHUNK_NODES);
            chunk.clear();
            if !read(&mut |graph| graph.encode_links(range.clone(), nodes, &mut chunk)) {
                return Ok(None);
            }
            // Outside the lock: growing this large buffer copies it.
            buffer.extend_from_slice(&chunk);
        }
        let len = buffer.len() + nodes * header.vector_dim * 4 + 4;
        // The old file stays until the new one is complete, so both must fit.
        let directory = path.parent().unwrap_or(path);
        if !leaves_reserve(crate::fs_util::available_bytes(directory), len as u64) {
            return Err(GaussError::ResourceExhausted(format!(
                "less than {len} bytes and the reserve are free on the disk"
            )));
        }
        let mut next = 0;
        let stream = GraphStream {
            fill: |out: &mut Vec<u8>| {
                let range = next..nodes.min(next + CHUNK_NODES);
                next = range.end;
                // Others write to this disk too.
                if !leaves_reserve(crate::fs_util::available_bytes(directory), 0) {
                    return Err(std::io::ErrorKind::StorageFull.into());
                }
                if range.is_empty()
                    || read(&mut |graph| {
                        for value in range.clone().filter_map(|i| graph.vectors.get(i)).flatten() {
                            out.extend_from_slice(&value.to_le_bytes());
                        }
                    })
                {
                    return Ok(());
                }
                Err(std::io::Error::other("live graph save ended early"))
            },
            buffer,
            position: 0,
            crc: Some(crc32fast::Hasher::new()),
        };
        // Not durable: a file that a crash cut short fails its checksum.
        let written = atomic_write_persistent_stream_as(
            path,
            FileType::Segment,
            len as u64,
            stream,
            Durability::PacedScratch,
        );
        match written {
            Ok(()) => Ok(Some(SavedGraph { graph: id, nodes })),
            Err(_) if ended.get() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Loads the graph for a collection with exactly these settings. No node
    /// counts as indexed until [`Self::confirm_live`] has checked it.
    /// `Ok(None)`: the file belongs to other settings, or `stop` ended it.
    pub(crate) fn load_live(
        path: &Path,
        vector_dim: usize,
        m: usize,
        ef_construction: usize,
        metric: DistanceMetric,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<Self>> {
        let file = PersistentFile::open(path)?;
        let bad = |reason: &str| corrupt(path, reason);
        let mut reader = GraphReader {
            input: std::io::BufReader::with_capacity(BUFFER_BYTES, file.reader()),
            crc: crc32fast::Hasher::new(),
            remaining: file
                .len()
                .checked_sub(4)
                .ok_or_else(|| bad("live graph is truncated"))?,
        };
        let mut raw = Vec::new();
        reader.bytes(SAVED_MAGIC.len(), &mut raw)?;
        if raw != SAVED_MAGIC {
            return Err(bad("bad live graph magic"));
        }
        let header_len = reader.u32(&mut raw)?;
        reader.bytes(header_len, &mut raw)?;
        let header: SavedHeader = serde_json::from_slice(&raw)?;
        if (header.vector_dim, header.m, header.ef_construction) != (vector_dim, m, ef_construction)
            || header.metric != metric
        {
            return Ok(None);
        }
        let nodes = header.nodes;
        // Every node takes at least its fixed fields, which bounds the
        // allocations below by the file's own size.
        if nodes
            .checked_mul(vector_dim * 4 + 5)
            .is_none_or(|least| least > reader.remaining)
            || header.entry_point.is_none_or(|entry| entry >= nodes)
            || header.entry_candidates.iter().any(|&entry| entry >= nodes)
        {
            return Err(bad("live graph header does not match its body"));
        }
        let mut graph = HnswGraph::new(m, ef_construction);
        graph.nodes.reserve_exact(nodes);
        graph.node_ids.reserve_exact(nodes);
        graph.vectors.reserve(nodes, vector_dim);
        for index in 0..nodes {
            if index % CHUNK_NODES == 0 && stop() {
                return Ok(None);
            }
            let id_len = reader.u32(&mut raw)?;
            reader.bytes(id_len, &mut raw)?;
            let id = std::str::from_utf8(&raw).map_err(|_| bad("live graph id is not UTF-8"))?;
            graph.node_ids.push(id.to_string());
            reader.bytes(1, &mut raw)?;
            let layers = usize::from(raw[0]);
            let mut connections = Vec::with_capacity(layers);
            for _ in 0..layers {
                let links = reader.u32(&mut raw)?;
                reader.bytes(links.saturating_mul(4), &mut raw)?;
                let layer: Vec<usize> = raw
                    .chunks_exact(4)
                    .map(|b| u32::from_le_bytes(b.try_into().expect("four bytes")) as usize)
                    .collect();
                if layer.iter().any(|&neighbor| neighbor >= nodes) {
                    return Err(bad("live graph link is out of range"));
                }
                connections.push(layer);
            }
            graph.nodes.push(HnswNode { connections });
        }
        let mut vector = Vec::with_capacity(vector_dim);
        for index in 0..nodes {
            if index % CHUNK_NODES == 0 && stop() {
                return Ok(None);
            }
            reader.bytes(vector_dim * 4, &mut raw)?;
            vector.clear();
            vector.extend(
                raw.chunks_exact(4)
                    .map(|b| f32::from_le_bytes(b.try_into().expect("four bytes"))),
            );
            graph.vectors.push(&vector)?;
        }
        let expected = reader.crc.clone().finalize();
        let mut trailer = [0_u8; 4];
        reader.input.read_exact(&mut trailer)?;
        if reader.remaining != 0 || u32::from_le_bytes(trailer) != expected {
            return Err(bad("live graph checksum mismatch"));
        }
        graph.entry_point = header.entry_point;
        graph.max_layer = header.max_layer;
        graph.entry_candidates = header.entry_candidates;
        let mut index = Self::from_payload(H2qgPayload {
            vector_dim,
            nprobe: 0,
            mode: H2qgMode::Hnsw,
            quantization: QuantizationPlan::default(),
            cells: Vec::new(),
            hnsw: Some(graph),
            metric,
        });
        index.indexed_ids.clear();
        index.save_state.saved_nodes = nodes;
        Ok(Some(index))
    }

    /// Distinguishes this graph from one installed in its place.
    pub(crate) fn id(&self) -> u64 {
        self.save_state.graph
    }

    /// Indexed points that searches still scan because nothing links to them.
    pub(crate) fn unlinked_points(&self) -> usize {
        (self.payload.hnsw.as_ref()).map_or(0, |graph| graph.unlinked.len())
    }

    /// Indexes `point` without searching for its neighbours: every search
    /// scans it until [`Self::plan_links`] and [`Self::link`] have linked it.
    /// Only before the first [`Self::insert_point`] into a loaded graph.
    pub(crate) fn append_unlinked(&mut self, point: &Point) -> Result<()> {
        let mut vector = point.vector.clone();
        if vector.len() != self.payload.vector_dim {
            return Err(GaussError::DimensionMismatch {
                expected: self.payload.vector_dim,
                actual: vector.len(),
            });
        }
        if !vector.iter().all(|value| value.is_finite()) {
            return Err(GaussError::InvalidRequest("vector must be finite".into()));
        }
        if self.payload.metric == DistanceMetric::Cosine {
            crate::search::normalize(&mut vector);
        }
        let graph = (self.payload.hnsw.as_mut())
            .ok_or_else(|| GaussError::InvalidRequest("HNSW index has no graph".to_string()))?;
        let node = graph.nodes.len();
        graph.store_unlinked(point.id.clone(), &vector)?;
        let level = hnsw_random_level(splitmix64(0x9e37_79b9_7f4a_7c15 ^ node as u64), graph.m);
        graph.nodes.push(HnswNode {
            connections: vec![Vec::new(); level + 1],
        });
        if graph.unlinked.is_empty() {
            graph.unlinked.start = node;
        }
        graph.unlinked.end = node + 1;
        self.indexed_ids.insert(point.id.clone());
        Ok(())
    }

    /// The links of the unlinked node after the next `skip`, which is the slow
    /// part of an insert and only reads. `None` when there is no such node.
    pub(crate) fn plan_links(&self, skip: usize) -> Option<Result<LinkPlan>> {
        let graph = self.payload.hnsw.as_ref()?;
        let node = graph.unlinked.clone().nth(skip)?;
        Some(graph.plan_links(node))
    }

    /// Links the next unlinked nodes as `plans`, made in that order, say. They
    /// may be older than inserts of other points. After an error the graph is
    /// partial and must be discarded.
    pub(crate) fn link(&mut self, plans: Vec<LinkPlan>) -> Result<()> {
        let Some(graph) = self.payload.hnsw.as_mut() else {
            return Ok(());
        };
        for plan in plans {
            graph.link(plan)?;
        }
        Ok(())
    }

    /// Counts the nodes of `range` as indexed whose vector is what `live`
    /// returns for their id now.
    pub(crate) fn confirm_live<'a>(
        &mut self,
        range: Range<usize>,
        live: impl Fn(&str) -> Option<&'a [f32]>,
    ) {
        let Some(graph) = &self.payload.hnsw else {
            return;
        };
        let mut current = Vec::with_capacity(self.payload.vector_dim);
        for index in range {
            let id = &graph.node_ids[index];
            let Some(vector) = live(id) else {
                continue;
            };
            current.clear();
            current.extend_from_slice(vector);
            if self.payload.metric == DistanceMetric::Cosine {
                crate::search::normalize(&mut current);
            }
            if graph.vectors.get(index) == Some(current.as_slice()) {
                self.indexed_ids.insert(id.clone());
            }
        }
    }
}

/// A finished save, for [`H2qgIndex::mark_saved`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct SavedGraph {
    graph: u64,
    nodes: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const DIM: usize = 16;

    fn point(id: &str, vector: Vec<f32>) -> Point {
        Point {
            id: id.into(),
            vector,
            vectors: HashMap::new(),
            sparse_vector: None,
            payload: serde_json::Value::Null,
        }
    }

    fn points(count: usize, dim: usize) -> Vec<Point> {
        let mut state = 7_u64;
        (0..count)
            .map(|i| {
                let vector = (0..dim)
                    .map(|_| {
                        state = splitmix64(state);
                        (state >> 40) as f32 / (1_u64 << 24) as f32 - 0.5
                    })
                    .collect();
                point(&format!("p{i}"), vector)
            })
            .collect()
    }

    fn build(points: &[Point], dim: usize, metric: DistanceMetric) -> H2qgIndex {
        H2qgIndex::build_mutable_hnsw_with_params_cancellable(
            points,
            dim,
            None,
            None,
            metric,
            false,
            &AtomicBool::new(false),
        )
        .unwrap()
    }

    fn load(path: &Path, metric: DistanceMetric, live: &[Point]) -> Result<Option<H2qgIndex>> {
        let live: HashMap<&str, &[f32]> = live
            .iter()
            .map(|point| (point.id.as_str(), point.vector.as_slice()))
            .collect();
        let loaded =
            H2qgIndex::load_live(path, DIM, HNSW_M, HNSW_EF_CONSTRUCTION, metric, &|| false)?;
        Ok(loaded.map(|mut index| {
            index.confirm_live(0..index.cells(), |id| live.get(id).copied());
            index
        }))
    }

    fn save(index: &H2qgIndex, path: &Path) -> Option<SavedGraph> {
        H2qgIndex::save_live(path, |visit| {
            visit(index);
            true
        })
        .unwrap()
    }

    #[test]
    fn saved_graph_loads_identical_for_unchanged_points() {
        for metric in [DistanceMetric::Cosine, DistanceMetric::L2] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("live.gdx");
            let points = points(600, DIM);
            let index = build(&points, DIM, metric);
            assert!(save(&index, &path).is_some());
            let loaded = load(&path, metric, &points).unwrap().unwrap();
            assert_eq!(
                serde_json::to_vec(&loaded.payload).unwrap(),
                serde_json::to_vec(&index.payload).unwrap()
            );
            assert_eq!(loaded.indexed_ids, index.indexed_ids);
        }
    }

    #[test]
    fn changed_deleted_and_new_points_do_not_count_as_indexed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.gdx");
        let mut live = points(600, DIM);
        save(&build(&live, DIM, DistanceMetric::Cosine), &path).unwrap();
        live[0].vector = live[1].vector.iter().map(|v| -v).collect();
        live.swap_remove(2);
        live.push(point("new", vec![0.25; DIM]));
        let mut loaded = load(&path, DistanceMetric::Cosine, &live).unwrap().unwrap();
        assert!(!loaded.contains("p0") && !loaded.contains("p2") && !loaded.contains("new"));
        assert_eq!(loaded.indexed_points(), 598);
        // The caller's catch-up covers exactly the points that are missing.
        for point in &live {
            if !loaded.contains(&point.id) {
                loaded.insert_point(point, DIM).unwrap();
            }
        }
        assert_eq!(loaded.indexed_points(), live.len());
    }

    #[test]
    fn damaged_or_foreign_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.gdx");
        let points = points(300, DIM);
        save(&build(&points, DIM, DistanceMetric::Cosine), &path).unwrap();
        assert!(load(&path, DistanceMetric::L2, &points).unwrap().is_none());
        let good = fs::read(&path).unwrap();
        for at in (0..good.len()).step_by(211) {
            let mut bytes = good.clone();
            bytes[at] ^= 0x40;
            fs::write(&path, &bytes).unwrap();
            assert!(
                !matches!(load(&path, DistanceMetric::Cosine, &points), Ok(Some(_))),
                "byte {at}"
            );
        }
        for keep in [0, 3, 11, 60, good.len() / 2, good.len() - 1] {
            fs::write(&path, &good[..keep]).unwrap();
            assert!(
                load(&path, DistanceMetric::Cosine, &points).is_err(),
                "{keep}"
            );
        }
    }

    #[test]
    fn a_save_covers_the_nodes_it_started_with_while_the_graph_grows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.gdx");
        let all = points(CHUNK_NODES + 900, DIM);
        let (first, later) = all.split_at(CHUNK_NODES + 500);
        let index = std::cell::RefCell::new(build(first, DIM, DistanceMetric::L2));
        let arriving = Cell::new(0);
        let saved = H2qgIndex::save_live(&path, |visit| {
            visit(&index.borrow());
            for point in later.iter().skip(arriving.get()).take(100) {
                index.borrow_mut().insert_point(point, DIM).unwrap();
            }
            arriving.set(arriving.get() + 100);
            true
        })
        .unwrap()
        .unwrap();
        assert_eq!(saved.nodes, first.len());
        assert!(index.borrow().cells() > first.len());
        let loaded = load(&path, DistanceMetric::L2, &all).unwrap().unwrap();
        assert_eq!(loaded.indexed_points(), first.len());
        for point in first.iter().step_by(97) {
            let found = loaded
                .candidate_refs_controlled(&point.vector, 1, Some(64), None, None)
                .unwrap();
            assert_eq!(found.first(), Some(&point.id.as_str()));
        }
    }

    /// Searches find an unlinked node at once, and linking in batches planned
    /// before other inserts gives a graph as good as one insert at a time.
    #[test]
    fn unlinked_points_are_found_and_then_linked_as_well_as_inserted_ones() {
        let all = points(3_600, DIM);
        let (old, newer) = all.split_at(3_000);
        let (newer, during) = newer.split_at(500);
        let base = build(old, DIM, DistanceMetric::L2);
        let mut one_by_one = base.clone();
        for point in newer.iter().chain(during) {
            one_by_one.insert_point(point, DIM).unwrap();
        }
        let mut index = base;
        for point in newer {
            index.append_unlinked(point).unwrap();
        }
        assert_eq!(index.unlinked_points(), 500);
        assert_eq!(index.indexed_points(), 3_500);
        assert!(!index.save_due(), "its new nodes have no links");
        let first = |index: &H2qgIndex, point: &Point| {
            let found = index.candidate_refs_controlled(&point.vector, 1, Some(64), None, None);
            found.unwrap()[0].to_string()
        };
        for point in newer {
            assert_eq!(first(&index, point), point.id);
        }
        let mut during_batches = during.chunks(25);
        while index.unlinked_points() > 0 {
            let plans: Vec<_> = (0..128)
                .map_while(|skip| index.plan_links(skip))
                .collect::<Result<_>>()
                .unwrap();
            // These change neighbours that the plans have already seen.
            for point in during_batches.next().unwrap_or_default() {
                index.insert_point(point, DIM).unwrap();
            }
            index.link(plans).unwrap();
        }
        assert!(index.save_due());
        let graph = index.payload.hnsw.as_ref().unwrap();
        for (node, links) in graph.nodes.iter().enumerate() {
            assert!(!links.connections[0].is_empty(), "node {node} has no links");
            for (layer, links) in links.connections.iter().enumerate() {
                let most = if layer == 0 { graph.m0 } else { graph.m };
                assert!(links.len() <= most && !links.contains(&node));
                assert_eq!(links.iter().collect::<HashSet<_>>().len(), links.len());
                assert!((links.iter()).all(|&nb| graph.nodes[nb].connections.len() > layer));
            }
        }
        let recall = |index: &H2qgIndex| {
            let mut hits = 0;
            for query in points(3_800, DIM)[3_600..].iter() {
                let mut exact: Vec<_> = all[..3_500 + during.len()].iter().collect();
                exact.sort_by(|a, b| {
                    let distance = |p: &Point| squared_l2(&p.vector, &query.vector);
                    distance(a).total_cmp(&distance(b))
                });
                let found = index
                    .candidate_refs_controlled(&query.vector, 10, Some(40), None, None)
                    .unwrap();
                hits += exact[..10]
                    .iter()
                    .filter(|p| found[..10].contains(&p.id.as_str()))
                    .count();
            }
            hits as f64 / 2_000.0
        };
        let (linked, inserted) = (recall(&index), recall(&one_by_one));
        println!("recall linked {linked}, inserted {inserted}");
        assert!(linked >= inserted - 0.01, "{linked} against {inserted}");
    }

    #[test]
    fn a_save_that_ends_early_keeps_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.gdx");
        let points = points(300, DIM);
        let index = build(&points, DIM, DistanceMetric::L2);
        save(&index, &path).unwrap();
        let before = fs::read(&path).unwrap();
        let replacement = build(&points[..200], DIM, DistanceMetric::L2);
        for (stop_at, swap_at) in [(0, 9), (1, 9), (2, 9), (9, 1), (9, 2)] {
            let calls = Cell::new(0);
            let result = H2qgIndex::save_live(&path, |visit| {
                let call = calls.replace(calls.get() + 1);
                visit(if call >= swap_at {
                    &replacement
                } else {
                    &index
                });
                call < stop_at
            });
            assert!(result.unwrap().is_none(), "{stop_at} {swap_at}");
            assert_eq!(fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn a_save_never_brings_back_the_directory_of_a_dropped_collection() {
        let dir = tempfile::tempdir().unwrap();
        let collection = dir.path().join("docs");
        let path = collection.join(DIRECTORY).join("live.gdx");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let index = build(&points(300, DIM), DIM, DistanceMetric::L2);
        let calls = Cell::new(0);
        let result = H2qgIndex::save_live(&path, |visit| {
            visit(&index);
            // Dropped after the links were read, before the file is created.
            if calls.replace(calls.get() + 1) == 1 {
                fs::remove_dir_all(&collection).unwrap();
            }
            true
        });
        assert!(result.is_err());
        assert!(!collection.exists());
    }

    #[test]
    fn a_save_keeps_disk_space_for_the_database() {
        assert!(leaves_reserve(None, 5));
        assert!(leaves_reserve(Some(DISK_RESERVE_BYTES + 5), 5));
        assert!(!leaves_reserve(Some(DISK_RESERVE_BYTES + 4), 5));
        assert!(!leaves_reserve(Some(u64::MAX - 1), u64::MAX));
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        assert!(crate::fs_util::available_bytes(dir.path()).unwrap() > 0);
        assert_eq!(
            crate::fs_util::available_bytes(&dir.path().join("none")),
            None
        );
    }

    #[test]
    fn a_growing_graph_is_saved_in_quarters_and_a_resting_one_at_once() {
        let mut index = build(&points(400, DIM), DIM, DistanceMetric::L2);
        let dir = tempfile::tempdir().unwrap();
        assert!(index.save_due());
        let saved = save(&index, &dir.path().join("live.gdx")).unwrap();
        index.mark_saved(saved);
        assert!(!index.save_due());
        let extra = points(520, DIM);
        for point in &extra[400..410] {
            index.insert_point(point, DIM).unwrap();
        }
        assert!(!index.save_due() && !index.save_due(), "too little is new");
        for point in &extra[410..450] {
            index.insert_point(point, DIM).unwrap();
        }
        assert!(!index.save_due(), "an eighth is new and it just grew");
        assert!(index.save_due(), "it stopped growing");
        for point in &extra[450..500] {
            index.insert_point(point, DIM).unwrap();
        }
        assert!(index.save_due(), "a quarter is new");
        index.save_failed();
        assert!(!index.save_due(), "a failed save waits");
        index.save_state.failed_at = std::time::Instant::now().checked_sub(RETRY_AFTER);
        assert!(index.save_due());
    }

    /// `SAVED_GRAPH=save|load|none SAVED_FILE=... SAVED_POINTS=n cargo test
    /// --release -p chirondb-core --lib saved_graph_timing -- --ignored --nocapture`
    #[test]
    #[ignore = "timing experiment"]
    fn saved_graph_timing() {
        const D: usize = 100;
        let mode = std::env::var("SAVED_GRAPH").unwrap();
        let path = PathBuf::from(std::env::var("SAVED_FILE").unwrap());
        let count = std::env::var("SAVED_POINTS").unwrap().parse().unwrap();
        let mib = |field: &str| {
            let pid = std::process::id().to_string();
            let out = std::process::Command::new("ps")
                .args(["-o", field, "-p", &pid])
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            text.trim().parse::<u64>().unwrap() / 1024
        };
        let points = points(count, D);
        println!("{mode}: points rss {} MiB", mib("rss="));
        let started = std::time::Instant::now();
        if mode == "save" {
            let index = build(&points, D, DistanceMetric::Cosine);
            println!(
                "build {:.1} s, rss {} MiB",
                started.elapsed().as_secs_f32(),
                mib("rss=")
            );
            for _ in 0..3 {
                let started = std::time::Instant::now();
                save(&index, &path).unwrap();
                println!("save {:.2} s", started.elapsed().as_secs_f32());
            }
            println!("file {} MiB", fs::metadata(&path).unwrap().len() >> 20);
            return;
        }
        let live: HashMap<&str, &[f32]> = points
            .iter()
            .map(|point| (point.id.as_str(), point.vector.as_slice()))
            .collect();
        let started = std::time::Instant::now();
        let mut index = H2qgIndex::load_live(
            &path,
            D,
            HNSW_M,
            HNSW_EF_CONSTRUCTION,
            DistanceMetric::Cosine,
            &|| false,
        )
        .unwrap()
        .unwrap();
        println!("read {:.2} s", started.elapsed().as_secs_f32());
        index.confirm_live(0..index.cells(), |id| live.get(id).copied());
        println!(
            "load {:.2} s, indexed {}, rss {} MiB",
            started.elapsed().as_secs_f32(),
            index.indexed_points(),
            mib("rss=")
        );
    }
}
