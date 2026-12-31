//! Saves each live graph during maintenance and loads it after a restart.
//! The file is only a cache (see `h2qg::saved`): any problem with it costs a
//! normal index build, never an error for the caller.

use super::*;
use crate::h2qg::{H2qgIndex, saved};

pub(super) fn path(collection_dir: &Path) -> PathBuf {
    collection_dir.join(saved::DIRECTORY).join("graph.gdx")
}

impl Db {
    pub const LIVE_GRAPH_SAVE_INTERVAL: Duration = Duration::from_secs(30);

    /// Saves each live graph that changed enough since its last save, so the
    /// next open loads it instead of building it. Call it about every
    /// [`Self::LIVE_GRAPH_SAVE_INTERVAL`]; it returns at once when nothing is
    /// due. It takes the collection lock only for one short read per chunk of
    /// nodes, so writes and searches continue. Ends early for a shutdown or a
    /// restore; the previous file then stays.
    pub fn save_live_graphs(&self) {
        // A common frontier opens a new copy of the collections each time,
        // which leaves the graphs behind.
        if !self.durability_ready()
            || crate::security::onboarding::has_common_frontier(&self.data_dir).unwrap_or(true)
        {
            return;
        }
        let collections = {
            let inner = self.inner.read();
            inner
                .collections
                .iter()
                .map(|(name, coll)| {
                    (
                        name.clone(),
                        Arc::clone(coll),
                        path(&collection_dir(&inner.root, name)),
                    )
                })
                .collect::<Vec<_>>()
        };
        for (name, coll, path) in collections {
            let Some(_task) = self.build_lifecycle.register() else {
                return;
            };
            let ended =
                || self.build_lifecycle.is_cancelled() || self.maintenance.load(Ordering::Acquire);
            if ended() || crate::streamer::memory_pressure() {
                return;
            }
            let (due, obsolete) = {
                let mut collection = coll.write();
                let building = collection.index_build_in_flight || collection.sealing.is_some();
                match collection.streamer.hnsw.as_mut() {
                    Some(graph) => (graph.save_due(), false),
                    None => (false, !building && path.exists()),
                }
            };
            if obsolete {
                discard(&path, &name);
            }
            if !due {
                continue;
            }
            let started = Instant::now();
            let saved = path
                .parent()
                .map_or(Ok(()), |directory| {
                    if directory.is_dir() {
                        return Ok(());
                    }
                    // Never the parents: the collection may just be dropped.
                    Ok(fs::create_dir(directory)?)
                })
                .and_then(|()| {
                    H2qgIndex::save_live(&path, |visit| {
                        if ended() {
                            return false;
                        }
                        if let Some(graph) = &coll.read().streamer.hnsw {
                            visit(graph);
                        }
                        true
                    })
                });
            // A drop or a restore may have replaced the collection meanwhile.
            let current = self
                .inner
                .read()
                .collections
                .get(&name)
                .is_some_and(|now| Arc::ptr_eq(now, &coll));
            match saved {
                _ if !current => discard(&path, &name),
                Ok(Some(saved)) => {
                    if let Some(graph) = coll.write().streamer.hnsw.as_mut() {
                        graph.mark_saved(saved);
                    }
                    tracing::info!(
                        collection = name,
                        duration_ms = started.elapsed().as_millis() as u64,
                        "live graph saved for the next restart"
                    );
                }
                Ok(None) => {}
                Err(error) => {
                    if let Some(graph) = coll.write().streamer.hnsw.as_mut() {
                        graph.save_failed();
                    }
                    tracing::warn!(%error, collection = name, "live graph was not saved");
                }
            }
        }
    }
}

fn discard(path: &Path, collection: &str) {
    if let Some(directory) = path.parent()
        && directory.exists()
        && let Err(error) = durable_remove_dir_all(directory)
    {
        tracing::warn!(%error, collection, "an obsolete live graph was not removed");
    }
}

/// Nodes linked in one hold of the collection's write lock, which waits for
/// the running searches while new ones wait for it. They are not linked to
/// each other, so it must stay a small part of the graph.
const LINK_BATCH: usize = 256;

/// Installs a loaded graph at once, with the points it lacks as nodes that
/// every search scans, and then links those nodes while reads and writes go
/// on. Returns `false` when another streamer or graph took over and the caller
/// must look for the build that is due now.
pub(super) fn serve_and_catch_up(
    mut graph: H2qgIndex,
    checked_from: u64,
    coll: &RwLock<Collection>,
    base_lsn: u64,
    cascade: Arc<std::sync::atomic::AtomicBool>,
    lifecycle: &build_lifecycle::BuildLifecycle,
) -> Result<bool> {
    let id = graph.id();
    let unusable = |error: GaussError| {
        tracing::warn!(%error, "discarded a loaded live graph");
        Ok(false)
    };
    graph.set_cascade(cascade);
    let seq = {
        let collection = coll.read();
        if let Err(error) = cover(&mut graph, &collection.streamer, checked_from) {
            return unusable(error);
        }
        collection.streamer.replace_seq()
    };
    {
        let mut collection = coll.write();
        if collection.streamer.base_lsn != base_lsn {
            return Ok(false);
        }
        // Only what changed since the lock above.
        if let Err(error) = cover(&mut graph, &collection.streamer, seq) {
            return unusable(error);
        }
        collection.streamer.install_hnsw(graph);
        collection.recall.invalidate();
    }
    let mut linked = 0;
    loop {
        let mut plans = Vec::new();
        // The first ones may be all there is of a new topic.
        while plans.len() < (linked / 4).clamp(1, LINK_BATCH) {
            if lifecycle.is_cancelled() {
                return Err(GaussError::ResourceExhausted(
                    "live graph catch-up cancelled during shutdown".to_string(),
                ));
            }
            let collection = coll.read();
            let current = collection.streamer.hnsw.as_ref();
            let Some(graph) = current.filter(|graph| graph.id() == id) else {
                return Ok(false);
            };
            match graph.plan_links(plans.len()) {
                Some(plan) => plans.push(plan?),
                None => break,
            }
        }
        let mut collection = coll.write();
        let current = collection.streamer.hnsw.as_mut();
        let Some(graph) = current.filter(|graph| graph.id() == id) else {
            return Ok(false);
        };
        linked += plans.len();
        if let Err(error) = graph.link(plans) {
            collection.streamer.hnsw = None;
            return unusable(error);
        }
        if graph.unlinked_points() == 0 {
            collection.recall.invalidate();
            collection.index_build_in_flight = false;
            return Ok(true);
        }
    }
}

/// Makes `graph` index exactly the live points, given that it did except for
/// the points that are new and those that changed after `seq`.
fn cover(graph: &mut H2qgIndex, streamer: &crate::streamer::Streamer, seq: u64) -> Result<()> {
    for id in streamer.all_replaced_after(seq) {
        graph.remove_from_indexed(id);
    }
    if graph.indexed_points() < streamer.points.len() {
        for point in streamer.points.values() {
            if !graph.contains(&point.id) {
                graph.append_unlinked(point)?;
            }
        }
    }
    Ok(())
}

/// The saved graph with every node checked against the live points, and the
/// replacement sequence from which the caller's catch-up must continue.
pub(super) fn load(
    path: &Path,
    coll: &RwLock<Collection>,
    lifecycle: &build_lifecycle::BuildLifecycle,
) -> Option<(H2qgIndex, u64)> {
    if !path.exists() {
        return None;
    }
    let started = Instant::now();
    let (vector_dim, m, ef_construction, metric, replace_seq) = {
        let collection = coll.read();
        let config = &collection.config;
        let or_default = |value: Option<u32>, default: usize| {
            value.filter(|v| *v != 0).map_or(default, |v| v as usize)
        };
        (
            config.vector_dim,
            or_default(config.hnsw_m, crate::h2qg::HNSW_M),
            or_default(
                config.hnsw_ef_construction,
                crate::h2qg::HNSW_EF_CONSTRUCTION,
            ),
            config.metric,
            collection.streamer.replace_seq(),
        )
    };
    let stop = || lifecycle.is_cancelled();
    let mut graph = match H2qgIndex::load_live(path, vector_dim, m, ef_construction, metric, &stop)
    {
        Ok(graph) => graph?,
        Err(error) => {
            tracing::warn!(%error, "saved live graph was not usable; building the index");
            return None;
        }
    };
    let nodes = graph.cells();
    for first in (0..nodes).step_by(saved::CHUNK_NODES) {
        if stop() {
            return None;
        }
        let collection = coll.read();
        graph.confirm_live(first..nodes.min(first + saved::CHUNK_NODES), |id| {
            let point = collection.streamer.points.get(id)?;
            Some(point.vector.as_slice())
        });
    }
    // The same limit as `Streamer::hnsw_needs_rebuild`: ghosts crowd the beam.
    if nodes > 2 * graph.indexed_points() {
        return None;
    }
    tracing::info!(
        nodes,
        indexed = graph.indexed_points(),
        duration_ms = started.elapsed().as_millis() as u64,
        "live graph loaded instead of built"
    );
    Some((graph, replace_seq))
}
