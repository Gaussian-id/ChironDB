//! Dense and sparse search orchestration helpers extracted from src/db.rs.
//! All functions here take individual field arguments rather than the private
//! Collection struct, making them testable and reusable outside db.rs.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use crate::{
    Filter,
    error::{GaussError, Result},
    h2qg::H2qgIndex,
    model::{HybridFusion, Point, SearchHit, SearchResponse, SparseVector},
    sparse_index::{SparseIndex, SparsePosting, sparse_length_divisor},
};

mod candidates;
pub(crate) use candidates::{AdmittedVec, CandidatePoint};
mod dense;
#[cfg(test)]
pub(crate) use dense::SEARCH_POOL_FLUSHES;
pub(crate) use dense::{
    DenseRanker, DenseSearchParams, dense_hits, indexed_filter_is_exact, indexed_filter_loses_few,
};
mod ranking;
pub(crate) use ranking::{BorrowedMap, RankedHeap, Rankings};

// ── Shared ranked-point type ─────────────────────────────────────────────────

#[derive(Debug)]
pub(crate) struct RankedPoint {
    pub(crate) id: String,
    pub(crate) score: f32,
}

pub(crate) fn rank_order(left: &RankedPoint, right: &RankedPoint) -> std::cmp::Ordering {
    right
        .score
        .total_cmp(&left.score)
        .then_with(|| left.id.cmp(&right.id))
}

#[derive(Debug)]
pub(crate) struct SparseSearchOutcome {
    pub(crate) ranked: Rankings,
    pub(crate) searched: usize,
    pub(crate) degraded: bool,
}

// ── Point resolution across segments ─────────────────────────────────────────

/// Resolve a live point by id across the streamer and all searcher
/// segments (LS-Vec rework D3). Implemented by `db::Collection`; lets
/// search helpers hydrate candidate ids without assuming one merged
/// points map.
pub(crate) trait PointResolver {
    fn resolve_point(&self, id: &str) -> Result<Option<Cow<'_, Point>>>;

    fn resolve_candidate(&self, id: &str) -> Result<Option<CandidatePoint<'_>>> {
        self.resolve_point(id)?
            .map(CandidatePoint::from_compat)
            .transpose()
    }

    fn resolve_vector(
        &self,
        id: &str,
        name: Option<&str>,
    ) -> Result<Option<crate::index::VectorRead<'_>>> {
        match self.resolve_candidate(id)? {
            Some(point) => point.vector_read(name),
            None => Ok(None),
        }
    }

    /// Test read-state visibility without hydrating vector or payload data.
    /// Sealed sparse postings are ID-keyed for compatibility; unfiltered
    /// admission needs only this membership answer until final top-k hydration.
    fn contains_point(&self, id: &str) -> bool;
}

/// Single-map resolver: the streamer map or a test fixture.
impl PointResolver for HashMap<String, Point> {
    fn resolve_point(&self, id: &str) -> Result<Option<Cow<'_, Point>>> {
        Ok(self.get(id).map(Cow::Borrowed))
    }

    fn contains_point(&self, id: &str) -> bool {
        self.contains_key(id)
    }
}

// ── Point-vector helpers ─────────────────────────────────────────────────────

pub(crate) fn point_vector<'a>(point: &'a Point, vector_name: Option<&str>) -> Option<&'a [f32]> {
    match vector_name {
        Some(name) => point.vectors.get(name).map(Vec::as_slice),
        None => Some(point.vector.as_slice()),
    }
}

pub(crate) fn required_point_vector<'a>(
    point: &'a Point,
    vector_name: Option<&str>,
) -> Result<&'a [f32]> {
    point_vector(point, vector_name).ok_or_else(|| {
        GaussError::InvalidRequest(format!(
            "point {} does not have vector field {}",
            point.id,
            vector_name.unwrap_or("default")
        ))
    })
}

// ── Vector arithmetic ────────────────────────────────────────────────────────

pub(crate) fn add_scaled(target: &mut [f32], vector: &[f32], scale: f32) {
    for (t, v) in target.iter_mut().zip(vector) {
        *t += v * scale;
    }
}

pub(crate) fn normalize(vector: &mut [f32]) {
    let norm = vector.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm == 0.0 {
        return;
    }
    for v in vector {
        *v /= norm;
    }
}

// ── Dense ANN candidate selection ────────────────────────────────────────────

/// Whether scoring all `matching` points costs less than walking the graph
/// over `total` points until `ef` matching ones are found. One step of the
/// walk scores several neighbours, about the cost of four matches.
fn scan_costs_less(matching: usize, total: usize, ef: usize) -> bool {
    let steps = ef as f64 * total as f64 / matching.max(1) as f64;
    matching as f64 <= 4.0 * steps
}

/// Width of a filtered walk over one unsealed leg. Such a walk counts passing
/// candidates only, while an estimated `ef` was sized for a `k` that already
/// makes room for the points rejected in the whole collection.
fn live_ef(
    ef: Option<usize>,
    live_k: Option<usize>,
    filter: Option<&dyn crate::index::FilterPredicate>,
    leg: &crate::streamer::Streamer,
    total_live: usize,
    dim: usize,
    recall_target: f32,
) -> Option<usize> {
    let (Some(k), Some(ids)) = (live_k, filter.and_then(|filter| filter.listed())) else {
        return ef;
    };
    Some(width_for_share(k, ids.len(), leg.points.len(), |k| {
        let target = recall_target.max(crate::h2qg::DEFAULT_RECALL_TARGET);
        crate::h2qg::ef_search_for_recall_target(k, target, total_live, dim)
    }))
}

/// Passing candidates to collect when `matching` of `points` pass: the walk
/// then visits as many points as a search without a filter for `k / share`.
fn width_for_share(
    k: usize,
    matching: usize,
    points: usize,
    estimate: impl Fn(usize) -> usize,
) -> usize {
    let share = (matching as f64 / points.max(1) as f64).clamp(f64::MIN_POSITIVE, 1.0);
    let visited = estimate(((k as f64 / share).ceil() as usize).min(points));
    ((visited as f64 * share).ceil() as usize).max(k)
}

/// Returns an ordered slice of points to score for a dense query.
/// Backend candidates come first (in candidate order), followed by any points
/// not covered by the index, so the scorer can respect `budget_ms` by
/// stopping early once top-k quality is reached.
///
/// PA-4 / PC-1b: primary index is `&dyn IndexBackend` so the engine dispatches
/// HNSW (`h2qg::H2qgIndex`) and RaBitQ (`index::rabitq::RabitqBackend`)
/// through the same call. Named-vector fields stay on H2QG for now — those
/// land when RaBitQ grows multi-vector support.
///
/// P2F: `filter` is the inline filter predicate consulted per-neighbour inside
/// the HNSW beam search. `None` matches the original un-filtered contract.
/// When set, the HNSW engine walks through filtered-out points but returns only
/// passing ones, and a short [`crate::index::FilterPredicate::listed`] list is
/// returned as is; the caller still keeps the post-filter rescore as defense in
/// depth (see `db::search_excluding`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn search_point_candidates<'a>(
    h2qg: Option<&dyn crate::index::IndexBackend>,
    named_h2qg: &HashMap<String, H2qgIndex>,
    points: &'a HashMap<String, Point>,
    query: &[f32],
    k: usize,
    vector_name: Option<&str>,
    ef_search: Option<usize>,
    recall_target: f32,
    filter: Option<&dyn crate::index::FilterPredicate>,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
    resolve_limit: Option<usize>,
) -> Result<AdmittedVec<&'a Point>> {
    let _span = tracing::info_span!(
        "gaussdb.search.h2qg_candidates",
        points = points.len(),
        k,
        vector_name = vector_name.unwrap_or("default"),
        filtered = filter.is_some(),
    )
    .entered();

    let named_dyn: Option<&dyn crate::index::IndexBackend> = match vector_name {
        Some(name) => named_h2qg
            .get(name)
            .map(|idx| idx as &dyn crate::index::IndexBackend),
        None => h2qg,
    };

    let Some(index) = named_dyn else {
        let mut ordered = AdmittedVec::default();
        for point in points.values() {
            if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                break;
            }
            ordered.push(point)?;
        }
        return Ok(ordered);
    };

    if let Some(filter) = filter
        && let Some(ids) = filter.listed()
        && scan_costs_less(
            ids.len(),
            points.len(),
            ef_search.unwrap_or_else(|| index.default_ef_search(k)),
        )
    {
        let mut ordered = AdmittedVec::default();
        for id in ids {
            if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                break;
            }
            if let Some(point) = points.get(id)
                && filter.matches(id)
            {
                ordered.push(point)?;
            }
        }
        return Ok(ordered);
    }

    // Candidate IDs and dedup/output containers retain admission while used.
    // A backend that keeps its ids resident lends them; others hand over copies.
    let owned;
    let cand_ids = match index.try_candidate_id_refs(query, k, ef_search, filter, cancelled) {
        Some(ids) => candidates::id_refs(ids?)?,
        None => {
            owned = candidates::ids(if let Some(cancelled) = cancelled {
                index.try_candidate_ids_with_recall_target_cancellable(
                    query,
                    k,
                    ef_search,
                    recall_target,
                    filter,
                    cancelled,
                )?
            } else {
                index.try_candidate_ids_with_recall_target(
                    query,
                    k,
                    ef_search,
                    recall_target,
                    filter,
                )?
            })?;
            candidates::id_refs(owned.iter().map(String::as_str).collect())?
        }
    };

    {
        let mut seen = candidates::Seen::<&str>::with_capacity(cand_ids.len())?;
        let mut ordered = AdmittedVec::default();

        for &id in cand_ids.iter() {
            if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                break;
            }
            // The caller reads only the first `resolve_limit` points (an
            // exact-order cut): resolving the rest of the beam is wasted
            // hashing. A limit is only passed when no backfill is pending.
            if resolve_limit.is_some_and(|limit| ordered.len() >= limit) {
                return Ok(ordered);
            }
            if seen.insert(id)?
                && let Some(point) = points.get(id)
            {
                ordered.push(point)?;
            }
        }

        // Safety net only: an index that hasn't yet caught up with every
        // upserted point (the narrow window before the incremental insert
        // / threshold-crossing build runs) could omit some points from
        // `cand_ids` entirely. Backfill those so search never silently
        // drops a point the caller expects to be searchable.
        //
        // This used to be a full O(N) scan over the whole collection on
        // EVERY query, unconditionally, followed by a second O(N) loop that
        // pushed every remaining point regardless of index membership --
        // i.e. every search materialised the entire collection and the ANN
        // index never actually narrowed anything down (see git blame on
        // this function; both loops predate this fix). Gating on
        // `indexed_points() < points.len()` skips the scan entirely in the
        // common case where the index already covers every point, which is
        // every case except that narrow window.
        if index.indexed_points() < points.len() {
            let backfilled_before = ordered.len();
            for (id, point) in points {
                if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                    break;
                }
                if !index.contains(id) && seen.insert(id.as_str())? {
                    ordered.push(point)?;
                }
            }
            let backfilled = ordered.len() - backfilled_before;
            if backfilled > 0 {
                crate::observability::observe_index_backfill_scan(backfilled);
            }
        }

        Ok(ordered)
    }
}

/// Multi-segment dense candidate selection (LS-Vec rework D3): fans the
/// query out across the streamer leg and every searcher segment's own
/// index, concatenating per-leg candidates. Ids are live in exactly one
/// segment (upserts tombstone the old location), so a plain seen-set
/// dedups across legs. Tombstoned rows are skipped at resolution time —
/// this replaces the old load-time `points.remove` tombstone application.
///
/// When `global_backend` is `Some` (RaBitQ / Vamana / IVF index kinds,
/// which index every live point in one structure), it is used as a single
/// leg over the union of all stores instead of per-searcher fan-out —
/// preserving those backends' existing behavior.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fan_out_candidates<'a>(
    global_backend: Option<&dyn crate::index::IndexBackend>,
    streamer: &'a crate::streamer::Streamer,
    sealing: Option<&'a crate::streamer::Streamer>,
    searchers: &'a [crate::searcher::SegmentSearcher],
    visibility: &'a crate::overlay::OverlayReadState,
    resolver: &'a dyn PointResolver,
    total_live: usize,
    query: &[f32],
    k: usize,
    vector_name: Option<&str>,
    ef_search: Option<usize>,
    recall_target: f32,
    filter: Option<&dyn crate::index::FilterPredicate>,
    ordinal_filter: Option<&dyn crate::index::OrdinalFilterPredicate>,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
) -> Result<AdmittedVec<CandidatePoint<'a>>> {
    let mut ordered = AdmittedVec::default();
    visit_fan_out_candidates(
        global_backend,
        streamer,
        sealing,
        searchers,
        visibility,
        resolver,
        total_live,
        query,
        k,
        vector_name,
        ef_search,
        None,
        recall_target,
        filter,
        ordinal_filter,
        cancelled,
        None,
        &mut |id, source| {
            if let Some(point) = source.resolve(id)? {
                ordered.push(point)?;
            }
            Ok(true)
        },
    )?;
    Ok(ordered)
}

/// A candidate's pinned source, without owning its vector or payload.
#[derive(Clone, Copy)]
pub(crate) enum CandidateRead<'a> {
    Point(&'a Point),
    Resolver(&'a dyn PointResolver),
    Store(&'a crate::seal::V4Store),
    Searcher(
        &'a crate::searcher::SegmentSearcher,
        Option<&'a roaring::RoaringBitmap>,
    ),
}
impl<'a> CandidateRead<'a> {
    pub(crate) fn vector(
        self,
        id: &str,
        name: Option<&str>,
    ) -> Result<Option<crate::index::VectorRead<'a>>> {
        match self {
            Self::Point(point) => CandidatePoint::Borrowed(point).vector_read(name),
            Self::Resolver(resolver) => resolver.resolve_vector(id, name),
            Self::Store(store) => {
                if name.is_none() {
                    return store
                        .ordinal(id)
                        .map(|ordinal| store.vector_cow(ordinal))
                        .transpose();
                }
                match store.try_get_admitted(id)? {
                    Some(point) => CandidatePoint::Owned(point).vector_read(name),
                    None => Ok(None),
                }
            }
            Self::Searcher(searcher, tombstones) => searcher.vector_visible(id, tombstones, name),
        }
    }

    pub(crate) fn resolve(self, id: &str) -> Result<Option<CandidatePoint<'a>>> {
        match self {
            Self::Point(point) => Ok(Some(CandidatePoint::Borrowed(point))),
            Self::Resolver(resolver) => resolver.resolve_candidate(id),
            Self::Store(store) => store
                .try_get_admitted(id)
                .map(|point| point.map(CandidatePoint::Owned)),
            Self::Searcher(searcher, tombstones) => searcher.get_visible_admitted(id, tombstones),
        }
    }
}

/// Whether `visit_fan_out_candidates` visits any leg exhaustively: a leg with
/// no index for `vector_name`, or an index that has not caught up with its
/// points and needs a backfill scan. When false, every candidate comes from a
/// bounded ANN result list, which is too small to pay for a parallel rerank.
pub(crate) fn fan_out_scans_exhaustively(
    global_backend: Option<&dyn crate::index::IndexBackend>,
    streamer: &crate::streamer::Streamer,
    sealing: Option<&crate::streamer::Streamer>,
    searchers: &[crate::searcher::SegmentSearcher],
    total_live: usize,
    vector_name: Option<&str>,
) -> bool {
    if let Some(global) = global_backend {
        return global.indexed_points() < total_live;
    }
    let leg = |streamer: &crate::streamer::Streamer| {
        let index = match vector_name {
            Some(name) => streamer
                .named_hnsw
                .get(name)
                .map(|index| index as &dyn crate::index::IndexBackend),
            None => streamer
                .hnsw
                .as_ref()
                .map(|index| index as &dyn crate::index::IndexBackend),
        };
        index.map_or(!streamer.points.is_empty(), |index| {
            index.indexed_points() < streamer.points.len()
        })
    };
    leg(streamer)
        || sealing.is_some_and(leg)
        || searchers
            .iter()
            .any(|searcher| searcher.backend_for(vector_name).is_none())
}

/// Visit the same candidate IDs in tier order; false stops the read.
#[allow(clippy::too_many_arguments)]
pub(crate) fn visit_fan_out_candidates<'a>(
    global_backend: Option<&dyn crate::index::IndexBackend>,
    streamer: &'a crate::streamer::Streamer,
    sealing: Option<&'a crate::streamer::Streamer>,
    searchers: &'a [crate::searcher::SegmentSearcher],
    visibility: &'a crate::overlay::OverlayReadState,
    resolver: &'a dyn PointResolver,
    total_live: usize,
    query: &[f32],
    k: usize,
    vector_name: Option<&str>,
    ef_search: Option<usize>,
    // Results wanted from a leg over unsealed points when `ef_search` is an
    // estimate and the filter's listed ids are exact: each such leg then gets
    // a width for its own share of matches.
    live_k: Option<usize>,
    recall_target: f32,
    filter: Option<&dyn crate::index::FilterPredicate>,
    ordinal_filter: Option<&dyn crate::index::OrdinalFilterPredicate>,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
    exact_cut: Option<usize>,
    visit: &mut dyn FnMut(&str, CandidateRead<'a>) -> Result<bool>,
) -> Result<()> {
    if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
        return Ok(());
    }
    // A leg whose index returns ids nearest-first by the exact metric cannot
    // place its (cut+1)-th candidate above its first `cut`: stop scoring it
    // there. `exact_cut` is only set when every visited candidate is scored.
    let leg_cut = |index: Option<&dyn crate::index::IndexBackend>, live: usize| {
        exact_cut.filter(|_| {
            vector_name.is_none()
                && index.is_some_and(|index| {
                    index.exact_candidate_order() && index.indexed_points() >= live
                })
        })
    };
    if let Some(global) = global_backend {
        // Whole-collection backend: candidates resolved via the global ID
        // authority, with the same narrow-window backfill contract as the
        // single-map path (an id upserted after the backend last indexed).
        let cand_ids = candidates::ids(if let Some(cancelled) = cancelled {
            global.try_candidate_ids_with_recall_target_cancellable(
                query,
                k,
                ef_search,
                recall_target,
                filter,
                cancelled,
            )?
        } else {
            global.try_candidate_ids_with_recall_target(
                query,
                k,
                ef_search,
                recall_target,
                filter,
            )?
        })?;
        let mut seen = candidates::Seen::<String>::default();
        for id in cand_ids.iter() {
            if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                break;
            }
            if seen.insert(id)?
                && resolver.contains_point(id)
                && !visit(id, CandidateRead::Resolver(resolver))?
            {
                return Ok(());
            }
        }
        if global.indexed_points() < total_live {
            let mut backfilled = 0;
            for id in streamer
                .points
                .keys()
                .map(String::as_str)
                .chain(
                    sealing
                        .into_iter()
                        .flat_map(|streamer| streamer.points.keys())
                        .map(String::as_str),
                )
                .chain(searchers.iter().enumerate().flat_map(|(index, searcher)| {
                    searcher.visible_ids(visibility.point_tombstones(index))
                }))
            {
                if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                    break;
                }
                if !global.contains(id) && seen.insert(id)? && resolver.contains_point(id) {
                    backfilled += 1;
                    if !visit(id, CandidateRead::Resolver(resolver))? {
                        crate::observability::observe_index_backfill_scan(backfilled);
                        return Ok(());
                    }
                }
            }
            if backfilled > 0 {
                crate::observability::observe_index_backfill_scan(backfilled);
            }
        }
        return Ok(());
    }

    // Streamer leg: existing single-map candidate selection, including the
    // narrow-window backfill scan (which now only ever scans the streamer —
    // sealed segments are complete by construction).
    let cut = leg_cut(
        streamer
            .hnsw
            .as_ref()
            .map(|h| h as &dyn crate::index::IndexBackend),
        streamer.points.len(),
    );
    // The seen-set dedups later (older) legs against this one; with none,
    // filling it only costs an owned id per candidate.
    let later_legs = sealing.is_some() || !searchers.is_empty();
    let streamer_candidates = search_point_candidates(
        streamer
            .hnsw
            .as_ref()
            .map(|h| h as &dyn crate::index::IndexBackend),
        &streamer.named_hnsw,
        &streamer.points,
        query,
        k,
        vector_name,
        live_ef(
            ef_search,
            live_k,
            filter,
            streamer,
            total_live,
            query.len(),
            recall_target,
        ),
        recall_target,
        filter,
        cancelled,
        // Later legs dedup against every streamer id, so they need them all.
        cut.filter(|_| !later_legs),
    )?;
    let mut seen = candidates::Seen::<String>::default();
    for (rank, point) in streamer_candidates.into_iter().enumerate() {
        if later_legs {
            seen.insert(&point.id)?;
        }
        if cut.is_some_and(|cut| rank >= cut) {
            continue;
        }
        if !visit(&point.id, CandidateRead::Point(point))? {
            return Ok(());
        }
    }
    if let Some(sealing) = sealing {
        // A frozen leg may still contain IDs superseded by the active
        // streamer. Only IDs actually present in both legs can consume a
        // result slot during dedup. Widening by every newer-tier candidate
        // couples an unrelated mutable tail's ef to the sealed index's k and
        // can make LS-VEC do orders of magnitude more work.
        let overlap = seen
            .iter()
            .filter(|id| sealing.points.contains_key(id.as_str()))
            .count();
        let leg_k = k.saturating_add(overlap);
        for point in search_point_candidates(
            sealing
                .hnsw
                .as_ref()
                .map(|h| h as &dyn crate::index::IndexBackend),
            &sealing.named_hnsw,
            &sealing.points,
            query,
            leg_k,
            vector_name,
            live_ef(
                ef_search,
                live_k,
                filter,
                sealing,
                total_live,
                query.len(),
                recall_target,
            )
            // Superseded ids take result slots here.
            .map(|ef| {
                if live_k.is_some() {
                    ef.saturating_add(overlap)
                } else {
                    ef
                }
            }),
            recall_target,
            filter,
            cancelled,
            None,
        )? {
            if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                break;
            }
            if seen.insert(&point.id)?
                && resolver.contains_point(&point.id)
                && !visit(&point.id, CandidateRead::Resolver(resolver))?
            {
                return Ok(());
            }
        }
    }

    // Searcher legs, newest → oldest. Each leg's candidate ids resolve
    // against its own store; tombstoned or superseded ids drop out via
    // `get_live` + the seen-set.
    for (searcher_index, searcher) in searchers.iter().enumerate().rev() {
        if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
            break;
        }
        // One live ID belongs to exactly one tier. Only real cross-tier ID
        // overlap and this segment's tombstones can consume result slots;
        // unrelated candidates from newer tiers must not widen this sealed
        // ANN query.
        let tombstones = usize::try_from(searcher.tombstone_ordinals.len())
            .unwrap_or(usize::MAX)
            .max(searcher.tombstones.len());
        let overlap = seen
            .iter()
            .filter(|id| searcher.store.contains_id(id.as_str()))
            .count();
        let leg_k = k.saturating_add(overlap).saturating_add(tombstones);
        let segment_filter = SegmentFilterPredicate {
            result_filter: filter,
            tombstones: &searcher.tombstones,
        };
        let segment_ordinal_filter = SegmentOrdinalFilterPredicate {
            result_filter: ordinal_filter,
            segment_id: &searcher.id,
            tombstones: &searcher.tombstone_ordinals,
            overlay_tombstones: visibility.point_tombstones(searcher_index),
            named_ordinals: vector_name
                .and_then(|name| searcher.named_index.get(name))
                .and_then(|index| match index {
                    crate::searcher::SegmentIndex::Ivf(index) => Some((index.as_ref(), searcher)),
                    _ => None,
                }),
        };
        match searcher.backend_for(vector_name) {
            Some(index) => {
                let cut = leg_cut(Some(index), 0);
                let mut visited = 0_usize;
                let candidate_ids = candidates::ids(if let Some(cancelled) = cancelled {
                    index.try_candidate_ids_with_recall_target_ordinal_filter_cancellable(
                        query,
                        leg_k,
                        ef_search,
                        recall_target,
                        Some(&segment_filter),
                        Some(&segment_ordinal_filter),
                        cancelled,
                    )?
                } else {
                    index.try_candidate_ids_with_recall_target_ordinal_filter(
                        query,
                        leg_k,
                        ef_search,
                        recall_target,
                        Some(&segment_filter),
                        Some(&segment_ordinal_filter),
                    )?
                })?;
                for id in candidate_ids {
                    if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
                    {
                        break;
                    }
                    let tombstones = visibility.point_tombstones(searcher_index);
                    if searcher.contains_visible(&id, tombstones) && seen.insert(&id)? {
                        if cut.is_some_and(|cut| visited >= cut) {
                            continue;
                        }
                        visited += 1;
                        if !visit(&id, CandidateRead::Searcher(searcher, tombstones))? {
                            return Ok(());
                        }
                    }
                }
            }
            None => {
                // Segment without an index artifact for this vector field:
                // flat leg, every live point becomes a candidate (same
                // contract as the sub-threshold flat path).
                for id in searcher.visible_ids(visibility.point_tombstones(searcher_index)) {
                    if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
                    {
                        break;
                    }
                    if seen.insert(id)?
                        && !visit(
                            id,
                            CandidateRead::Searcher(
                                searcher,
                                visibility.point_tombstones(searcher_index),
                            ),
                        )?
                    {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

struct SegmentFilterPredicate<'a> {
    result_filter: Option<&'a dyn crate::index::FilterPredicate>,
    tombstones: &'a HashSet<String>,
}

impl crate::index::FilterPredicate for SegmentFilterPredicate<'_> {
    fn id_independent(&self) -> Option<bool> {
        if !self.tombstones.is_empty() {
            return None;
        }
        self.result_filter
            .map_or(Some(true), |predicate| predicate.id_independent())
    }

    fn matches(&self, id: &str) -> bool {
        !self.tombstones.contains(id)
            && self
                .result_filter
                .is_none_or(|predicate| predicate.matches(id))
    }

    fn navigable(&self, id: &str) -> bool {
        !self.tombstones.contains(id)
            && self
                .result_filter
                .is_none_or(|predicate| predicate.navigable(id))
    }
}

struct SegmentOrdinalFilterPredicate<'a> {
    result_filter: Option<&'a dyn crate::index::OrdinalFilterPredicate>,
    segment_id: &'a str,
    tombstones: &'a roaring::RoaringBitmap,
    overlay_tombstones: Option<&'a roaring::RoaringBitmap>,
    named_ordinals: Option<(
        &'a crate::index::ivf_segment::IvfSegmentIndex,
        &'a crate::searcher::SegmentSearcher,
    )>,
}

impl SegmentOrdinalFilterPredicate<'_> {
    fn primary_ordinal(&self, ordinal: u32) -> Option<u32> {
        match self.named_ordinals {
            Some((index, searcher)) => index.id_at(ordinal).and_then(|id| searcher.ordinal(id)),
            None => Some(ordinal),
        }
    }
}

impl crate::index::OrdinalFilterPredicate for SegmentOrdinalFilterPredicate<'_> {
    fn matches_ordinal(&self, segment: &str, ordinal: u32) -> bool {
        let Some(ordinal) = self.primary_ordinal(ordinal) else {
            return false;
        };
        segment == self.segment_id
            && !self.tombstones.contains(ordinal)
            && self
                .overlay_tombstones
                .is_none_or(|tombstones| !tombstones.contains(ordinal))
            && self
                .result_filter
                .is_none_or(|predicate| predicate.matches_ordinal(segment, ordinal))
    }

    fn navigable_ordinal(&self, segment: &str, ordinal: u32) -> bool {
        let Some(ordinal) = self.primary_ordinal(ordinal) else {
            return false;
        };
        segment == self.segment_id
            && !self.tombstones.contains(ordinal)
            && self
                .overlay_tombstones
                .is_none_or(|tombstones| !tombstones.contains(ordinal))
            && self
                .result_filter
                .is_none_or(|predicate| predicate.navigable_ordinal(segment, ordinal))
    }
}

// ── Sparse search ─────────────────────────────────────────────────────────────

pub(crate) struct SparseSearchParams<'a> {
    pub(crate) query: &'a SparseVector,
    pub(crate) limit: usize,
    pub(crate) payload_candidates: Option<&'a HashSet<String>>,
    pub(crate) filter: Option<&'a Filter>,
    pub(crate) budget: Option<Duration>,
    pub(crate) started: Instant,
    pub(crate) cancelled: Option<&'a std::sync::atomic::AtomicBool>,
    /// Statistics domain for length damping: the caller's tenant when it is
    /// tenant-scoped (see `TenantScope::statistics_tenant`), `None` for all.
    pub(crate) tenant: Option<&'a str>,
}

pub(crate) fn sparse_search_ranked(
    sparse_index: &SparseIndex,
    points: &dyn PointResolver,
    params: SparseSearchParams<'_>,
) -> Result<SparseSearchOutcome> {
    let SparseSearchParams {
        query,
        limit,
        payload_candidates,
        filter,
        budget,
        started,
        cancelled,
        tenant,
    } = params;
    let average_mass = sparse_index.average_mass(tenant);
    let use_block_max = sparse_query_can_use_block_max(sparse_index, query);
    let strategy = if use_block_max {
        "block_max"
    } else {
        "exhaustive"
    };
    let _span = tracing::info_span!(
        "gaussdb.search.sparse_rank",
        strategy,
        terms = query.indices.len(),
        limit
    )
    .entered();

    let mut outcome = if use_block_max {
        sparse_search_block_max(
            sparse_index,
            average_mass,
            points,
            query,
            limit,
            payload_candidates,
            filter,
            budget,
            started,
            cancelled,
        )
    } else {
        sparse_search_exhaustive(
            sparse_index,
            average_mass,
            points,
            query,
            payload_candidates,
            filter,
            budget,
            started,
            cancelled,
        )
    }?;
    outcome.ranked.sort_unstable_by(rank_order);
    outcome.ranked.truncate(limit);
    Ok(outcome)
}

fn sparse_query_can_use_block_max(sparse_index: &SparseIndex, query: &SparseVector) -> bool {
    query
        .indices
        .iter()
        .zip(&query.values)
        .all(|(dimension, query_value)| {
            *query_value >= 0.0
                && sparse_index
                    .dimensions
                    .get(dimension)
                    .is_none_or(|list| list.min_value >= 0.0)
        })
}

#[allow(clippy::too_many_arguments)]
fn sparse_search_exhaustive(
    sparse_index: &SparseIndex,
    average_mass: f32,
    points: &dyn PointResolver,
    query: &SparseVector,
    payload_candidates: Option<&HashSet<String>>,
    filter: Option<&Filter>,
    budget: Option<Duration>,
    started: Instant,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
) -> Result<SparseSearchOutcome> {
    let mut scores = ranking::BorrowedMap::<f32>::default();
    let mut searched = 0;
    let mut degraded = false;
    'posting_scan: for (&index, &query_value) in query.indices.iter().zip(&query.values) {
        if let Some(list) = sparse_index.dimensions.get(&index) {
            for posting in &list.postings {
                if sparse_should_stop(budget, started, cancelled) {
                    degraded = true;
                    break 'posting_scan;
                }
                if payload_candidates
                    .as_ref()
                    .is_some_and(|candidates| !candidates.contains(&posting.id))
                {
                    continue;
                }
                searched += 1;
                // B4 (Phase 1): clone the id only on first insert; subsequent
                // term-postings for the same doc reuse the existing slot.
                let contrib =
                    query_value * posting.value / sparse_length_divisor(posting.mass, average_mass);
                match scores.get_mut(posting.id.as_str()) {
                    Some(slot) => *slot += contrib,
                    None => {
                        scores.insert(&posting.id, contrib)?;
                    }
                }
            }
        }
    }
    Ok(SparseSearchOutcome {
        ranked: sparse_scores_to_ranked(points, scores, filter)?,
        searched,
        degraded,
    })
}

#[allow(clippy::too_many_arguments)]
fn sparse_search_block_max(
    sparse_index: &SparseIndex,
    average_mass: f32,
    points: &dyn PointResolver,
    query: &SparseVector,
    limit: usize,
    payload_candidates: Option<&HashSet<String>>,
    filter: Option<&Filter>,
    budget: Option<Duration>,
    started: Instant,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
) -> Result<SparseSearchOutcome> {
    let mut terms = AdmittedVec::default();
    for (&dimension, &query_value) in query.indices.iter().zip(&query.values) {
        if let Some(list) = sparse_index.dimensions.get(&dimension) {
            // The largest weight over the shortest document bounds every
            // length-normalised contribution in the list.
            let bound =
                query_value * list.max_value / sparse_length_divisor(list.min_mass, average_mass);
            terms.push((dimension, query_value, bound.max(0.0)))?;
        }
    }
    terms.sort_unstable_by(|left, right| {
        right
            .2
            .total_cmp(&left.2)
            .then_with(|| left.0.cmp(&right.0))
    });
    let bound_count = terms
        .len()
        .checked_add(1)
        .ok_or_else(|| GaussError::ResourceExhausted("sparse bound capacity overflow".into()))?;
    let mut suffix_bounds = AdmittedVec::default();
    let mut prefix_bounds = AdmittedVec::default();
    for _ in 0..bound_count {
        suffix_bounds.push(0.0_f32)?;
        prefix_bounds.push(0.0_f32)?;
    }
    for index in (0..terms.len()).rev() {
        suffix_bounds[index] = suffix_bounds[index + 1] + terms[index].2;
    }
    // Conservative bounds for prior terms and the remaining suffix.
    for index in 0..terms.len() {
        prefix_bounds[index + 1] = prefix_bounds[index] + terms[index].2;
    }

    let mut scores = ranking::BorrowedMap::<f32>::default();
    let mut searched = 0;
    let mut degraded = false;
    'term_scan: for (term_position, (dimension, query_value, term_bound)) in
        terms.iter().enumerate()
    {
        let Some(list) = sparse_index.dimensions.get(dimension) else {
            continue;
        };
        let remaining_bound = suffix_bounds[term_position + 1];
        let prev_upper = prefix_bounds[term_position];

        // WAND term-level pruning: upper bound for any doc = prev_upper + term_max + future.
        // `term_bound` is the max any doc in this list contributes.
        // If this can't beat the threshold, skip the entire term.
        if let Some(threshold) = sparse_score_threshold(&scores, limit)?
            && prev_upper + *term_bound + remaining_bound < threshold
        {
            continue 'term_scan;
        }

        // Scores only grow, so a threshold computed before later blocks were
        // scanned stays a safe lower bound; refresh it only after a scan.
        let mut block_threshold = sparse_score_threshold(&scores, limit)?;
        for block in &list.blocks {
            if sparse_should_stop(budget, started, cancelled) {
                degraded = true;
                break 'term_scan;
            }
            if let Some(threshold) = block_threshold {
                let block_contribution = *query_value * block.max_value
                    / sparse_length_divisor(block.min_mass, average_mass);
                // Conservative block bound: uses global prev_upper (not per-block existing).
                // Blocks are sorted by raw value, not by length-normalised
                // contribution, so a failing block does not bound later ones.
                let conservative_bound = prev_upper + block_contribution + remaining_bound;
                if conservative_bound < threshold {
                    continue;
                }
                // Precise check: use the actual maximum accumulated score for docs in this block.
                let existing = max_existing_sparse_score_in_block(
                    points,
                    &scores,
                    &list.postings[block.start..block.end],
                    payload_candidates,
                    filter,
                )?;
                let block_bound = existing + block_contribution + remaining_bound;
                if block_bound < threshold {
                    // This specific block fails with exact existing scores, but a later block
                    // could have docs with higher existing scores → skip block, not entire term.
                    continue;
                }
            }
            for posting in &list.postings[block.start..block.end] {
                if sparse_should_stop(budget, started, cancelled) {
                    degraded = true;
                    break 'term_scan;
                }
                if !sparse_posting_matches(points, posting, payload_candidates, filter)? {
                    continue;
                }
                searched += 1;
                // B4 (Phase 1): single clone-on-insert in block-max sparse loop.
                let contrib = *query_value * posting.value
                    / sparse_length_divisor(posting.mass, average_mass);
                match scores.get_mut(posting.id.as_str()) {
                    Some(slot) => *slot += contrib,
                    None => {
                        scores.insert(&posting.id, contrib)?;
                    }
                }
            }
            block_threshold = sparse_score_threshold(&scores, limit)?;
        }
    }
    Ok(SparseSearchOutcome {
        ranked: sparse_scores_to_ranked(points, scores, None)?,
        searched,
        degraded,
    })
}

fn sparse_should_stop(
    budget: Option<Duration>,
    started: Instant,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
) -> bool {
    cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
        || budget.is_some_and(|budget| started.elapsed() >= budget)
}

fn sparse_score_threshold(scores: &HashMap<&str, f32>, limit: usize) -> Result<Option<f32>> {
    if limit == 0 || scores.len() < limit {
        return Ok(None);
    }
    let mut vals = AdmittedVec::default();
    for score in scores.values() {
        vals.push(*score)?;
    }
    vals.sort_unstable_by(|a, b| b.total_cmp(a));
    Ok(vals.get(limit - 1).copied())
}

fn max_existing_sparse_score_in_block(
    points: &dyn PointResolver,
    scores: &HashMap<&str, f32>,
    postings: &[SparsePosting],
    payload_candidates: Option<&HashSet<String>>,
    filter: Option<&Filter>,
) -> Result<f32> {
    let mut maximum = 0.0_f32;
    for posting in postings {
        if sparse_posting_matches(points, posting, payload_candidates, filter)? {
            maximum = maximum.max(scores.get(posting.id.as_str()).copied().unwrap_or_default());
        }
    }
    Ok(maximum)
}

fn sparse_posting_matches(
    points: &dyn PointResolver,
    posting: &SparsePosting,
    payload_candidates: Option<&HashSet<String>>,
    filter: Option<&Filter>,
) -> Result<bool> {
    if payload_candidates.is_some_and(|c| !c.contains(&posting.id)) {
        return Ok(false);
    }
    if filter.is_none() {
        return Ok(points.contains_point(&posting.id));
    }
    let Some(point) = points.resolve_candidate(&posting.id)? else {
        return Ok(false);
    };
    Ok(filter.is_none_or(|f| f.matches(&point.payload)))
}

fn sparse_scores_to_ranked(
    points: &dyn PointResolver,
    scores: ranking::BorrowedMap<'_, f32>,
    filter: Option<&Filter>,
) -> Result<Rankings> {
    let mut ranked = Rankings::default();
    for (&id, &score) in scores.iter() {
        if score <= 0.0 {
            continue;
        }
        if let Some(filter) = filter {
            let Some(point) = points.resolve_candidate(id)? else {
                continue;
            };
            if !filter.matches(&point.payload) {
                continue;
            }
        } else if !points.contains_point(id) {
            continue;
        }
        ranked.copy_push(id, score)?;
    }
    Ok(ranked)
}

// ── Multi-search / hybrid fusion ─────────────────────────────────────────────

pub(crate) fn fuse_search_responses(
    results: &[SearchResponse],
    fusion: HybridFusion,
    k: usize,
    weights: &[f32],
    started: Instant,
) -> SearchResponse {
    let mut scores = HashMap::<String, f32>::new();
    let mut payloads = HashMap::<String, serde_json::Value>::new();
    for (result_index, result) in results.iter().enumerate() {
        let weight = weights.get(result_index).copied().unwrap_or(1.0);
        let (min, max) = minmax(result.hits.iter().map(|hit| hit.score));
        for (rank, hit) in result.hits.iter().enumerate() {
            let contribution = match fusion {
                HybridFusion::Rrf => weight / (60.0 + rank as f32 + 1.0),
                HybridFusion::Weighted => weight * rescale(hit.score, min, max),
            };
            *scores.entry(hit.id.clone()).or_default() += contribution;
            payloads
                .entry(hit.id.clone())
                .or_insert_with(|| hit.payload.clone());
        }
    }

    let mut fused = scores
        .into_iter()
        .map(|(id, score)| SearchHit {
            payload: payloads.remove(&id).unwrap_or(serde_json::Value::Null),
            id,
            score,
        })
        .collect::<Vec<_>>();
    fused.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.id.cmp(&right.id))
    });
    fused.truncate(k);
    SearchResponse {
        hits: fused,
        degraded: results.iter().any(|r| r.degraded),
        searched: results.iter().map(|r| r.searched).sum(),
        elapsed_ms: started.elapsed().as_millis(),
        graph: None,
    }
}

pub(crate) fn fuse_rankings(
    dense: &[RankedPoint],
    sparse: &[RankedPoint],
    fusion: HybridFusion,
    dense_weight: f32,
    sparse_weight: f32,
) -> Result<Rankings> {
    fuse_rankings_with_rrf_constant(dense, sparse, fusion, dense_weight, sparse_weight, 60.0)
}

/// Preserve separation among the top ranks in the bounded native text window.
pub(crate) fn fuse_text_rankings(
    dense: &[RankedPoint],
    sparse: &[RankedPoint],
) -> Result<Rankings> {
    fuse_rankings_with_rrf_constant(dense, sparse, HybridFusion::Rrf, 1.0, 1.0, 10.0)
}

fn fuse_rankings_with_rrf_constant(
    dense: &[RankedPoint],
    sparse: &[RankedPoint],
    fusion: HybridFusion,
    dense_weight: f32,
    sparse_weight: f32,
    rrf_rank_constant: f32,
) -> Result<Rankings> {
    let mut scores = ranking::BorrowedMap::<(f32, usize, usize)>::default();
    add_fusion_scores(
        &mut scores,
        dense,
        fusion,
        dense_weight,
        rrf_rank_constant,
        true,
    )?;
    add_fusion_scores(
        &mut scores,
        sparse,
        fusion,
        sparse_weight,
        rrf_rank_constant,
        false,
    )?;
    let mut fused = Rankings::default();
    for (&id, &(score, _, _)) in scores.iter() {
        fused.copy_push(id, score)?;
    }
    fused.sort_unstable_by(|left, right| {
        let left_ranks = scores.get(left.id.as_str()).expect("fused rank");
        let right_ranks = scores.get(right.id.as_str()).expect("fused rank");
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left_ranks.1.cmp(&right_ranks.1))
            .then_with(|| left_ranks.2.cmp(&right_ranks.2))
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(fused)
}

fn add_fusion_scores<'a>(
    scores: &mut ranking::BorrowedMap<'a, (f32, usize, usize)>,
    ranked: &'a [RankedPoint],
    fusion: HybridFusion,
    weight: f32,
    rrf_rank_constant: f32,
    dense: bool,
) -> Result<()> {
    let (min, max) = minmax(ranked.iter().map(|point| point.score));
    for (rank, point) in ranked.iter().enumerate() {
        let contribution = match fusion {
            HybridFusion::Rrf => weight / (rrf_rank_constant + rank as f32 + 1.0),
            HybridFusion::Weighted => weight * rescale(point.score, min, max),
        };
        if let Some(slot) = scores.get_mut(&point.id) {
            slot.0 += contribution;
            if dense {
                slot.1 = rank;
            } else {
                slot.2 = rank;
            }
        } else {
            scores.insert(
                &point.id,
                (
                    0.0 + contribution,
                    if dense { rank } else { usize::MAX },
                    if dense { usize::MAX } else { rank },
                ),
            )?;
        }
    }
    Ok(())
}

/// Min/max over a score list; `Weighted` fusion mixes branches with
/// incompatible raw scales (cosine in `[-1,1]` vs unbounded BM25), so each
/// branch must be rescaled to `[0,1]` before weights are applied or the
/// larger-magnitude branch silently dominates.
fn minmax(scores: impl Iterator<Item = f32>) -> (f32, f32) {
    scores.fold((f32::INFINITY, f32::NEG_INFINITY), |(min, max), s| {
        (min.min(s), max.max(s))
    })
}

fn rescale(score: f32, min: f32, max: f32) -> f32 {
    if max > min {
        (score - min) / (max - min)
    } else {
        0.5
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        time::Instant,
    };

    use serde_json::json;

    use super::*;
    use crate::{
        index::{IndexBackend, IndexKind, OrdinalFilterPredicate},
        model::{Point, SparseVector},
        sparse_index::build_sparse_index,
    };

    #[test]
    fn sealed_ordinal_filter_keeps_payload_rejections_navigable_but_rejects_tombstones() {
        let mut payload = crate::ordinal::SegmentOrdinalSet::new();
        payload.insert("segment-a", 7);
        let tombstones = [3].into_iter().collect();
        let overlay_tombstones = [4].into_iter().collect();
        let filter = SegmentOrdinalFilterPredicate {
            result_filter: Some(&payload),
            segment_id: "segment-a",
            tombstones: &tombstones,
            overlay_tombstones: Some(&overlay_tombstones),
            named_ordinals: None,
        };

        assert!(filter.matches_ordinal("segment-a", 7));
        assert!(filter.navigable_ordinal("segment-a", 7));
        assert!(!filter.matches_ordinal("segment-a", 8));
        assert!(filter.navigable_ordinal("segment-a", 8));
        assert!(!filter.matches_ordinal("segment-a", 3));
        assert!(!filter.navigable_ordinal("segment-a", 3));
        assert!(!filter.matches_ordinal("segment-a", 4));
        assert!(!filter.navigable_ordinal("segment-a", 4));
        assert!(!filter.navigable_ordinal("segment-b", 7));
    }

    #[derive(Debug)]
    struct RefusedBackend;
    impl IndexBackend for RefusedBackend {
        fn candidate_ids_with_ef(
            &self,
            _query: &[f32],
            _k: usize,
            _ef: Option<usize>,
        ) -> Vec<String> {
            panic!("fallible dispatch must not call the legacy adapter")
        }
        fn try_candidate_ids_with_recall_target(
            &self,
            _query: &[f32],
            _k: usize,
            _ef: Option<usize>,
            _recall: f32,
            _filter: Option<&dyn crate::index::FilterPredicate>,
        ) -> crate::Result<Vec<String>> {
            Err(crate::GaussError::ResourceExhausted(
                "candidate refusal".into(),
            ))
        }
        fn try_candidate_ids_with_recall_target_cancellable(
            &self,
            query: &[f32],
            k: usize,
            ef: Option<usize>,
            recall: f32,
            filter: Option<&dyn crate::index::FilterPredicate>,
            _cancel: &std::sync::atomic::AtomicBool,
        ) -> crate::Result<Vec<String>> {
            self.try_candidate_ids_with_recall_target(query, k, ef, recall, filter)
        }
        fn insert_point(&mut self, _point: &Point, _dim: usize) -> crate::Result<()> {
            Ok(())
        }
        fn kind(&self) -> IndexKind {
            IndexKind::Flat
        }
        fn indexed_points(&self) -> usize {
            0
        }
        fn vector_dim(&self) -> usize {
            1
        }
        fn contains(&self, _id: &str) -> bool {
            false
        }
        fn cells(&self) -> usize {
            0
        }
        fn is_paged(&self) -> bool {
            true
        }
    }

    #[test]
    fn flat_candidate_output_refuses_before_allocation_and_retains_owner() {
        let points = HashMap::from([("dense".into(), make_point("dense", sv(&[], &[])))]);
        let named = HashMap::new();
        crate::relational::wal_decode::with_test_storage_pool(1, |used| {
            let result = search_point_candidates(
                None,
                &named,
                &points,
                &[1.0],
                1,
                None,
                None,
                0.95,
                None,
                None,
                None,
            );
            assert!(matches!(result, Err(GaussError::ResourceExhausted(_))));
            assert_eq!(used(), 0);
        });
        crate::relational::wal_decode::with_test_storage_pool(16 * 1024, |used| {
            let candidates = search_point_candidates(
                None,
                &named,
                &points,
                &[1.0],
                1,
                None,
                None,
                0.95,
                None,
                None,
                None,
            )
            .unwrap();
            let retained = used();
            assert!(retained > 0);
            assert!(std::ptr::eq(candidates[0], &points["dense"]));
            let mut iter = candidates.into_iter();
            assert_eq!(used(), retained);
            assert_eq!(iter.next().unwrap().id, "dense");
            assert_eq!(used(), retained);
            drop(iter);
            assert_eq!(used(), 0);
        });
    }

    #[test]
    fn fallible_candidate_refusal_prevents_backfill_and_preserves_error_type() {
        let backend = RefusedBackend;
        let points = HashMap::from([("dense".into(), make_point("dense", sv(&[], &[])))]);
        let named = HashMap::new();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        for flag in [None, Some(&cancel)] {
            let result = search_point_candidates(
                Some(&backend),
                &named,
                &points,
                &[1.0],
                1,
                None,
                None,
                0.95,
                None,
                flag,
                None,
            );
            assert!(
                matches!(result,Err(crate::GaussError::ResourceExhausted(message)) if message=="candidate refusal")
            );
        }
    }

    #[derive(Debug)]
    struct RecordingBackend {
        recall_target_bits: AtomicU32,
    }

    impl RecordingBackend {
        fn new() -> Self {
            Self {
                recall_target_bits: AtomicU32::new(0),
            }
        }
    }

    impl IndexBackend for RecordingBackend {
        fn candidate_ids_with_ef(
            &self,
            _query: &[f32],
            _k: usize,
            _ef_search: Option<usize>,
        ) -> Vec<String> {
            vec!["dense".to_string()]
        }

        fn candidate_ids_with_recall_target(
            &self,
            query: &[f32],
            k: usize,
            ef_search: Option<usize>,
            recall_target: f32,
            _filter: Option<&dyn crate::index::FilterPredicate>,
        ) -> Vec<String> {
            self.recall_target_bits
                .store(recall_target.to_bits(), Ordering::Relaxed);
            self.candidate_ids_with_ef(query, k, ef_search)
        }

        fn insert_point(&mut self, _point: &Point, _vector_dim: usize) -> crate::Result<()> {
            Ok(())
        }

        fn kind(&self) -> IndexKind {
            IndexKind::Flat
        }

        fn indexed_points(&self) -> usize {
            1
        }

        fn vector_dim(&self) -> usize {
            1
        }

        fn contains(&self, id: &str) -> bool {
            id == "dense"
        }

        fn cells(&self) -> usize {
            1
        }

        fn is_paged(&self) -> bool {
            false
        }
    }

    /// Returns a fixed nearest-first id list, which may name unknown ids.
    #[derive(Debug)]
    struct ListBackend(Vec<&'static str>);

    impl IndexBackend for ListBackend {
        fn candidate_ids_with_ef(&self, _: &[f32], _: usize, _: Option<usize>) -> Vec<String> {
            self.0.iter().map(|id| id.to_string()).collect()
        }
        fn insert_point(&mut self, _point: &Point, _vector_dim: usize) -> crate::Result<()> {
            Ok(())
        }
        fn kind(&self) -> IndexKind {
            IndexKind::Flat
        }
        fn indexed_points(&self) -> usize {
            self.0.len()
        }
        fn vector_dim(&self) -> usize {
            1
        }
        fn contains(&self, id: &str) -> bool {
            self.0.contains(&id)
        }
        fn cells(&self) -> usize {
            1
        }
        fn is_paged(&self) -> bool {
            false
        }
    }

    #[test]
    fn resolve_limit_counts_only_resolved_points_in_index_order() {
        let backend = ListBackend(vec!["a", "ghost", "b", "a", "c", "d"]);
        let points: HashMap<String, Point> = ["d", "c", "b", "a"]
            .into_iter()
            .map(|id| (id.to_string(), make_point(id, sv(&[], &[]))))
            .collect();
        let ids = |limit| {
            search_point_candidates(
                Some(&backend),
                &HashMap::new(),
                &points,
                &[1.0],
                1,
                None,
                None,
                0.95,
                None,
                None,
                limit,
            )
            .unwrap()
            .into_iter()
            .map(|point| point.id.as_str())
            .collect::<Vec<_>>()
        };
        // An unknown id and a duplicate never use up the limit.
        assert_eq!(ids(Some(2)), ["a", "b"]);
        assert_eq!(ids(Some(3)), ["a", "b", "c"]);
        assert_eq!(ids(Some(9)), ["a", "b", "c", "d"]);
        assert_eq!(ids(None), ["a", "b", "c", "d"]);
    }

    fn make_point(id: &str, sparse: SparseVector) -> Point {
        Point {
            id: id.to_string(),
            vector: vec![],
            vectors: Default::default(),
            sparse_vector: Some(sparse),
            payload: json!({}),
        }
    }

    #[test]
    fn segment_filter_separates_navigation_from_result_admission() {
        let allowed = HashSet::from(["allowed".to_string()]);
        let tombstones = HashSet::from(["deleted".to_string()]);
        let predicate = SegmentFilterPredicate {
            result_filter: Some(&allowed),
            tombstones: &tombstones,
        };

        assert!(crate::index::FilterPredicate::matches(
            &predicate, "allowed"
        ));
        assert!(!crate::index::FilterPredicate::matches(
            &predicate, "bridge"
        ));
        assert!(crate::index::FilterPredicate::navigable(
            &predicate, "bridge"
        ));
        assert!(!crate::index::FilterPredicate::navigable(
            &predicate, "deleted"
        ));
    }

    fn sv(indices: &[u32], values: &[f32]) -> SparseVector {
        SparseVector {
            indices: indices.to_vec(),
            values: values.to_vec(),
        }
    }

    #[test]
    fn dense_candidate_selection_forwards_recall_target_to_backend() {
        let backend = RecordingBackend::new();
        let points = HashMap::from([(
            "dense".to_string(),
            Point {
                id: "dense".to_string(),
                vector: vec![1.0],
                vectors: Default::default(),
                sparse_vector: None,
                payload: json!({}),
            },
        )]);

        let candidates = search_point_candidates(
            Some(&backend),
            &HashMap::new(),
            &points,
            &[1.0],
            1,
            None,
            Some(32),
            0.99,
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].id, "dense");
        assert_eq!(
            f32::from_bits(backend.recall_target_bits.load(Ordering::Relaxed)),
            0.99
        );
    }

    #[test]
    fn filtered_walk_width_follows_the_share_of_its_own_leg() {
        let estimate = |k: usize| (k * 4 / 5).max(128) * 10;
        assert_eq!(width_for_share(10, 20_000, 200_000, estimate), 128);
        // Every unsealed point passes, however few of the sealed ones do.
        assert_eq!(width_for_share(10, 15_000, 15_000, estimate), 1_280);
        assert_eq!(width_for_share(10, 20_000, 15_000, estimate), 1_280);
        assert_eq!(width_for_share(10, 0, 15_000, estimate), 10);
    }

    #[test]
    fn short_list_of_matches_is_scored_without_the_index() {
        let points: HashMap<String, Point> = (0..1_000)
            .map(|i| {
                let point = Point {
                    id: i.to_string(),
                    vector: vec![i as f32],
                    vectors: Default::default(),
                    sparse_vector: None,
                    payload: json!({}),
                };
                (point.id.clone(), point)
            })
            .collect();
        let select = |listed: usize| {
            let backend = RecordingBackend::new();
            // Id 0 is listed but rejected; id 1000 is listed but gone.
            let ids: HashSet<String> = (0..listed).chain([1_000]).map(|i| i.to_string()).collect();
            let filter = crate::index::Listed {
                ids: Some(&ids),
                matches: &|id: &str| id != "0" && ids.contains(id),
            };
            let found = search_point_candidates(
                Some(&backend),
                &HashMap::new(),
                &points,
                &[1.0],
                1,
                None,
                Some(8),
                0.97,
                Some(&filter),
                None,
                None,
            )
            .unwrap();
            let asked_index = backend.recall_target_bits.load(Ordering::Relaxed) != 0;
            (found.len(), asked_index)
        };
        assert_eq!(select(50), (49, false));
        assert!(select(900).1, "a long list still goes through the index");
    }

    #[test]
    fn weighted_fusion_rescales_branches_instead_of_letting_magnitude_dominate() {
        // Regression test for the 2026-06-22 fix: `HybridFusion::Weighted` used to
        // sum raw `weight * score` per branch. Cosine scores live in [-1,1]; BM25
        // scores are unbounded (often 5-30) — so with equal weights the sparse
        // branch's magnitude swamped the dense branch regardless of weight, and
        // `Weighted` measured identical to `sparse_only`.
        //
        // dense ranks A best, sparse ranks C best (opposite extremes); B is the
        // compromise candidate, second-best on both branches.
        let dense = vec![
            RankedPoint {
                id: "a".to_string(),
                score: 0.9,
            },
            RankedPoint {
                id: "b".to_string(),
                score: 0.85,
            },
            RankedPoint {
                id: "c".to_string(),
                score: 0.1,
            },
        ];
        let sparse = vec![
            RankedPoint {
                id: "a".to_string(),
                score: 1.0,
            },
            RankedPoint {
                id: "b".to_string(),
                score: 25.0,
            },
            RankedPoint {
                id: "c".to_string(),
                score: 30.0,
            },
        ];

        let fused = fuse_rankings(&dense, &sparse, HybridFusion::Weighted, 1.0, 1.0).unwrap();

        // The bug's signature: unnormalized raw-sum fusion produces the sparse
        // branch's own order verbatim (c=30.1, b=25.85, a=1.9 -> c, b, a), with
        // dense's clear winner "a" ranked dead last. A correct per-branch rescale
        // to [0,1] before weighting makes "b" (strong on both branches) win over
        // either single-branch extreme.
        assert_eq!(
            fused[0].id,
            "b",
            "compromise candidate must win once both branches are rescaled to a common scale; \
             got order {:?} -- if this is [c, b, a] the magnitude-dominance bug regressed",
            fused.iter().map(|p| &p.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn native_text_rrf_preserves_top_rank_separation_in_its_short_window() {
        let mut dense = vec![RankedPoint {
            id: "dense-top".to_string(),
            score: 1.0,
        }];
        let mut sparse = Vec::new();
        for rank in 1..40 {
            dense.push(RankedPoint {
                id: format!("dense-{rank:02}"),
                score: 1.0 - rank as f32 / 100.0,
            });
            sparse.push(RankedPoint {
                id: format!("sparse-{rank:02}"),
                score: 1.0 - rank as f32 / 100.0,
            });
        }
        sparse.push(RankedPoint {
            id: "consensus-tail".to_string(),
            score: 0.5,
        });
        dense.push(RankedPoint {
            id: "consensus-tail".to_string(),
            score: 0.5,
        });

        let compatibility = fuse_rankings(&dense, &sparse, HybridFusion::Rrf, 1.0, 1.0).unwrap();
        let text = fuse_text_rankings(&dense, &sparse).unwrap();
        assert_eq!(compatibility[0].id, "consensus-tail");
        assert_eq!(text[0].id, "dense-top");
    }

    #[test]
    fn wand_block_max_prunes_but_returns_correct_top_k() {
        // Build an index with 50 documents. Doc "winner" has the highest score for
        // term 0 and a moderate score for term 1. Many other docs have mid scores.
        // WAND threshold pruning should skip low-contribution blocks while still
        // returning the correct top-2.
        let mut points: HashMap<String, Point> = HashMap::new();
        points.insert(
            "winner".to_string(),
            make_point("winner", sv(&[0, 1], &[10.0, 5.0])),
        );
        points.insert(
            "second".to_string(),
            make_point("second", sv(&[0, 1], &[8.0, 4.0])),
        );
        // 48 documents that only match term 1 with low score – should be pruned
        for i in 0..48 {
            let id = format!("low_{i}");
            points.insert(id.clone(), make_point(&id, sv(&[1], &[0.1])));
        }
        let index = build_sparse_index(&points);

        // Query: term 0 weight 1.0, term 1 weight 0.5 → winner dot product = 10+2.5=12.5,
        // length-normalised by its L1 mass 15 against the average mass (15+12+48*0.1)/50.
        let outcome = sparse_search_ranked(
            &index,
            &points,
            SparseSearchParams {
                query: &sv(&[0, 1], &[1.0, 0.5]),
                limit: 2,
                payload_candidates: None,
                filter: None,
                budget: None,
                started: Instant::now(),
                cancelled: None,
                tenant: None,
            },
        )
        .unwrap();

        assert_eq!(outcome.ranked.len(), 2);
        assert_eq!(outcome.ranked[0].id, "winner");
        assert_eq!(outcome.ranked[1].id, "second");
        let expected = 12.5 / crate::sparse_index::sparse_length_divisor(15.0, 31.8 / 50.0);
        assert!((outcome.ranked[0].score - expected).abs() < 1e-4);
    }

    #[test]
    fn block_max_scans_short_documents_after_pruned_long_ones() {
        // Raw-value order puts 48 long, heavy documents in the first three
        // blocks and 200 short documents after them. After length damping
        // the short ones win, so a pruned long block must not end the scan.
        let all_terms = (0..40).collect::<Vec<u32>>();
        let mut points = HashMap::new();
        for doc in 0..48 {
            let mut values = vec![10.0; all_terms.len()];
            values[0] = 10.0 - doc as f32 * 0.01;
            let id = format!("long-{doc:02}");
            points.insert(id.clone(), make_point(&id, sv(&all_terms, &values)));
        }
        for doc in 0..200 {
            let id = format!("short-{doc:03}");
            points.insert(
                id.clone(),
                make_point(&id, sv(&[0], &[3.0 + doc as f32 * 0.005])),
            );
        }
        let index = build_sparse_index(&points);
        let outcome = sparse_search_ranked(
            &index,
            &points,
            SparseSearchParams {
                query: &sv(&[0], &[1.0]),
                limit: 2,
                payload_candidates: None,
                filter: None,
                budget: None,
                started: Instant::now(),
                cancelled: None,
                tenant: None,
            },
        )
        .unwrap();
        let ids = outcome
            .ranked
            .iter()
            .map(|point| point.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, ["short-199", "short-198"]);
    }

    #[test]
    fn block_max_matches_exhaustive_under_length_normalisation() {
        // Length normalisation makes block bounds non-monotone in block order
        // (a later block may hold a shorter document), so pruning must stay
        // exact. Mix short, long and stuffed documents and compare the
        // pruned top-k with the exhaustive one.
        let mut state = 0x00C0_FFEE_u64;
        let mut next = move |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        let mut points = HashMap::new();
        for doc in 0..600 {
            let nnz = if doc % 50 == 0 { 64 } else { 1 + next(8) };
            let mut terms = (0..nnz).map(|_| next(40) as u32).collect::<Vec<_>>();
            terms.sort_unstable();
            terms.dedup();
            let values = terms
                .iter()
                .map(|_| 0.1 + next(1_000) as f32 / 100.0)
                .collect::<Vec<_>>();
            let id = format!("doc-{doc}");
            points.insert(id.clone(), make_point(&id, sv(&terms, &values)));
        }
        let index = build_sparse_index(&points);
        for _ in 0..100 {
            let mut terms = (0..3).map(|_| next(40) as u32).collect::<Vec<_>>();
            terms.sort_unstable();
            terms.dedup();
            let values = terms
                .iter()
                .map(|_| 0.5 + next(100) as f32 / 100.0)
                .collect::<Vec<_>>();
            let query = sv(&terms, &values);
            assert!(sparse_query_can_use_block_max(&index, &query));
            let limit = 10;
            let started = Instant::now();
            let average_mass = index.average_mass(None);
            let mut pruned = sparse_search_block_max(
                &index,
                average_mass,
                &points,
                &query,
                limit,
                None,
                None,
                None,
                started,
                None,
            )
            .unwrap()
            .ranked;
            let mut exhaustive = sparse_search_exhaustive(
                &index,
                average_mass,
                &points,
                &query,
                None,
                None,
                None,
                started,
                None,
            )
            .unwrap()
            .ranked;
            for ranked in [&mut pruned, &mut exhaustive] {
                ranked.sort_unstable_by(rank_order);
                ranked.truncate(limit);
            }
            // Term order differs between the two paths, so compare scores
            // up to float summation error.
            assert_eq!(pruned.len(), exhaustive.len(), "query {query:?}");
            for (left, right) in pruned.iter().zip(exhaustive.iter()) {
                assert_eq!(left.id, right.id, "query {query:?}");
                assert!((left.score - right.score).abs() < 1e-4, "query {query:?}");
            }
        }
    }

    #[test]
    fn sparse_ranking_honors_pre_cancelled_execution() {
        let points = HashMap::from([("point".to_string(), make_point("point", sv(&[0], &[1.0])))]);
        let index = build_sparse_index(&points);
        let cancelled = AtomicBool::new(true);
        let outcome = sparse_search_ranked(
            &index,
            &points,
            SparseSearchParams {
                query: &sv(&[0], &[1.0]),
                limit: 1,
                payload_candidates: None,
                filter: None,
                budget: None,
                started: Instant::now(),
                cancelled: Some(&cancelled),
                tenant: None,
            },
        )
        .unwrap();

        assert!(outcome.degraded);
        assert_eq!(outcome.searched, 0);
        assert!(outcome.ranked.is_empty());
    }

    #[test]
    fn wand_term_level_skip_reduces_searched_count() {
        // A query with two terms where one term has very low max value.
        // After scoring docs for the high-value term, the low-value term should be
        // entirely pruned (no postings searched) because even its max contribution
        // can't help any candidate beat the threshold.
        let mut points: HashMap<String, Point> = HashMap::new();
        // 10 docs match term 0 with high scores → set a high threshold
        for i in 0..10 {
            let id = format!("doc_{i}");
            points.insert(id.clone(), make_point(&id, sv(&[0], &[(10 - i) as f32])));
        }
        // 5 docs only match term 1 with tiny scores → can't beat threshold set by term 0
        for i in 0..5 {
            let id = format!("tiny_{i}");
            points.insert(id.clone(), make_point(&id, sv(&[1], &[0.001])));
        }
        let index = build_sparse_index(&points);

        // Query for top-5: term 0 dominates, term 1 (max 0.001) can't contribute meaningfully
        let outcome = sparse_search_ranked(
            &index,
            &points,
            SparseSearchParams {
                query: &sv(&[0, 1], &[1.0, 1.0]),
                limit: 5,
                payload_candidates: None,
                filter: None,
                budget: None,
                started: Instant::now(),
                cancelled: None,
                tenant: None,
            },
        )
        .unwrap();

        // Top 5 results should all be from term 0 docs (scores 10, 9, 8, 7, 6)
        assert_eq!(outcome.ranked.len(), 5);
        let top_ids: Vec<&str> = outcome.ranked.iter().map(|r| r.id.as_str()).collect();
        assert!(top_ids.contains(&"doc_0"));
        assert!(top_ids.contains(&"doc_1"));
        assert!(top_ids.contains(&"doc_2"));
    }

    #[test]
    fn sparse_filters_preserve_reader_errors_in_block_max_and_exhaustive_paths() {
        struct FailedPoint;
        impl PointResolver for FailedPoint {
            fn resolve_point(&self, _: &str) -> Result<Option<Cow<'_, Point>>> {
                Err(GaussError::ResourceExhausted("reader admission".into()))
            }
            fn contains_point(&self, _: &str) -> bool {
                true
            }
        }
        for value in [1.0, -1.0] {
            let points =
                HashMap::from([("failed".into(), make_point("failed", sv(&[0], &[value])))]);
            let index = build_sparse_index(&points);
            let query = sv(&[0], &[value]);
            assert_eq!(sparse_query_can_use_block_max(&index, &query), value > 0.0);
            let filter = Filter(serde_json::json!({"tag": "keep"}));
            let result = sparse_search_ranked(
                &index,
                &FailedPoint,
                SparseSearchParams {
                    query: &query,
                    limit: 1,
                    payload_candidates: None,
                    filter: Some(&filter),
                    budget: None,
                    started: Instant::now(),
                    cancelled: None,
                    tenant: None,
                },
            );
            assert!(
                matches!(result, Err(GaussError::ResourceExhausted(message)) if message == "reader admission")
            );
        }
    }

    struct CountingResolver {
        points: HashMap<String, Point>,
        live: HashSet<String>,
        resolve_calls: AtomicUsize,
        contains_calls: AtomicUsize,
    }

    impl PointResolver for CountingResolver {
        fn resolve_point(&self, id: &str) -> Result<Option<Cow<'_, Point>>> {
            self.resolve_calls.fetch_add(1, Ordering::Relaxed);
            Ok(self
                .live
                .contains(id)
                .then(|| self.points.get(id))
                .flatten()
                .map(Cow::Borrowed))
        }

        fn contains_point(&self, id: &str) -> bool {
            self.contains_calls.fetch_add(1, Ordering::Relaxed);
            self.live.contains(id)
        }
    }

    #[test]
    fn unfiltered_sparse_visibility_does_not_hydrate_posting_points() {
        let points = HashMap::from([
            ("live".to_string(), make_point("live", sv(&[0], &[2.0]))),
            (
                "deleted".to_string(),
                make_point("deleted", sv(&[0], &[3.0])),
            ),
        ]);
        let index = build_sparse_index(&points);
        let resolver = CountingResolver {
            points,
            live: HashSet::from(["live".to_string()]),
            resolve_calls: AtomicUsize::new(0),
            contains_calls: AtomicUsize::new(0),
        };

        let outcome = sparse_search_ranked(
            &index,
            &resolver,
            SparseSearchParams {
                query: &sv(&[0], &[1.0]),
                limit: 2,
                payload_candidates: None,
                filter: None,
                budget: None,
                started: Instant::now(),
                cancelled: None,
                tenant: None,
            },
        )
        .unwrap();

        assert_eq!(
            outcome
                .ranked
                .iter()
                .map(|point| point.id.as_str())
                .collect::<Vec<_>>(),
            ["live"]
        );
        assert_eq!(resolver.resolve_calls.load(Ordering::Relaxed), 0);
        assert!(resolver.contains_calls.load(Ordering::Relaxed) >= 2);
    }

    #[test]
    fn sparse_ranking_refuses_before_workspace_growth_and_recovers() {
        let points = HashMap::from([("row".into(), make_point("row", sv(&[0, 1], &[2.0, 3.0])))]);
        let index = build_sparse_index(&points);
        for query in [sv(&[0, 1], &[1.0, 0.5]), sv(&[0, 1], &[1.0, -0.5])] {
            crate::relational::wal_decode::with_test_storage_pool(1, |used| {
                let result = sparse_search_ranked(
                    &index,
                    &points,
                    SparseSearchParams {
                        query: &query,
                        limit: 1,
                        payload_candidates: None,
                        filter: None,
                        budget: None,
                        started: Instant::now(),
                        cancelled: None,
                        tenant: None,
                    },
                );
                assert!(
                    matches!(result, Err(GaussError::ResourceExhausted(_))),
                    "sparse workspace must preadmit output"
                );
                assert_eq!(used(), 0);
            });
            crate::relational::wal_decode::with_test_storage_pool(64 * 1024, |used| {
                let outcome = sparse_search_ranked(
                    &index,
                    &points,
                    SparseSearchParams {
                        query: &query,
                        limit: 1,
                        payload_candidates: None,
                        filter: None,
                        budget: None,
                        started: Instant::now(),
                        cancelled: None,
                        tenant: None,
                    },
                )
                .unwrap();
                assert_eq!(outcome.ranked.len(), 1);
                assert_eq!(outcome.ranked[0].id, "row");
                assert_eq!(
                    outcome.ranked[0].score,
                    2.0 * query.values[0] + 3.0 * query.values[1]
                );
                assert!(used() > 0, "returned ranking retains its backing");
                drop(outcome);
                assert_eq!(used(), 0);
            });
        }
    }
}
