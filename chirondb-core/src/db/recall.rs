//! Recall policy and evidence. Calibration is process-local and generation-bound;
//! an unmeasured fallback is a search policy, never evidence of SLA attainment.
use super::{Collection, Db, RecallDriftReport, ef_search_from_curve};
use crate::relational::wal_decode::MetadataCharge;
use crate::search::PointResolver;
use crate::{CollectionConfig, GaussError, Result, SearchRequest};
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

// Bounded maintenance, not index-family/customer tuning controls. The oracle
// scores admitted bounded vector chunks outside collection guards.
const MAX_PROBES: usize = 256;
const MAX_DURATION: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecallHealth {
    Healthy,
    Breached,
    Unverified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecallUnverifiedReason {
    NoHeldOutQueries,
    StaleGeneration,
    PolicyNotMeasured,
    EmptyCollection,
    EvidenceExpired,
    MonitoringDisabled,
    MeasurementFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecallMonitoring {
    Manual,
    Disabled,
    Periodic { interval_seconds: u64 },
}

impl RecallMonitoring {
    fn freshness_limit(self) -> Option<Duration> {
        match self {
            Self::Manual => Some(Duration::from_secs(1800).saturating_add(MAX_DURATION)),
            Self::Disabled => None,
            Self::Periodic { interval_seconds } => {
                Some(Duration::from_secs(interval_seconds).saturating_add(MAX_DURATION))
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct MonitorConfig {
    configured: AtomicBool,
    interval_seconds: AtomicU64,
}

impl MonitorConfig {
    fn mode(&self) -> RecallMonitoring {
        if !self.configured.load(Ordering::Acquire) {
            RecallMonitoring::Manual
        } else {
            match self.interval_seconds.load(Ordering::Acquire) {
                0 => RecallMonitoring::Disabled,
                interval_seconds => RecallMonitoring::Periodic { interval_seconds },
            }
        }
    }
}

/// Historical evidence; its health applies only to this measured population
/// and operating point, independently of current policy/freshness eligibility.
#[derive(Clone, Debug, PartialEq)]
pub struct RecallObservation {
    pub generation: u64,
    pub k: usize,
    pub metric: crate::DistanceMetric,
    pub recall_target: f32,
    pub ef_search: usize,
    pub recall: f32,
    pub validation_queries: usize,
    pub evidence_age: Duration,
    pub health: RecallHealth,
}

/// Evidence for default-vector, unfiltered, non-budgeted search at this k.
/// This does not certify request overrides, named vectors, or every query.
#[derive(Clone, Debug, PartialEq)]
pub struct RecallStatusReport {
    pub health: RecallHealth,
    pub reason: Option<RecallUnverifiedReason>,
    pub generation: u64,
    pub k: usize,
    pub metric: crate::DistanceMetric,
    pub recall_target: f32,
    pub active_ef: usize,
    pub observed_recall: Option<f32>,
    /// Age of the current eligible measurement; absent when current health is unverified.
    pub evidence_age: Option<Duration>,
    pub validation_queries: usize,
    /// Only an independently validated, currently eligible operating point.
    pub ef_search_needed: Option<usize>,
    pub monitoring: RecallMonitoring,
    pub freshness_limit: Option<Duration>,
    pub last_measurement: Option<RecallObservation>,
}

#[derive(Clone, Debug)]
pub struct RecallCalibrationReport {
    pub curve: Vec<(usize, f32)>,
    pub validation: RecallStatusReport,
}

struct ValidationQueries {
    vectors: Vec<Vec<f32>>,
    _memory: MetadataCharge,
}

struct Calibration {
    generation: u64,
    k: usize,
    target: f32,
    metric: crate::DistanceMetric,
    validation_queries: usize,
    eligible_ef: Option<usize>,
    measurement_failed: bool,
    validation: Option<Arc<ValidationQueries>>,
    observed: Option<(usize, f32)>,
    observed_at: Option<Instant>,
    observation_revision: u64,
}

// Retaining the validation Arc makes identity ABA impossible while work is in
// flight. The revision also protects a newer observation of the same query set.
struct ObservationToken {
    validation: Arc<ValidationQueries>,
    revision: u64,
}

impl Calibration {
    fn observation_token(&self) -> Option<ObservationToken> {
        self.validation.as_ref().map(|validation| ObservationToken {
            validation: Arc::clone(validation),
            revision: self.observation_revision,
        })
    }

    fn matches_observation(&self, token: &ObservationToken) -> bool {
        self.observation_revision == token.revision
            && self
                .validation
                .as_ref()
                .is_some_and(|validation| Arc::ptr_eq(validation, &token.validation))
    }

    fn clear_observation(&mut self) {
        self.eligible_ef = None;
        self.measurement_failed = true;
        self.observation_revision = self.observation_revision.wrapping_add(1);
    }

    fn record_observation(&mut self, ef: usize, recall: f32) {
        self.observed = Some((ef, recall));
        self.observed_at = Some(Instant::now());
        self.eligible_ef = (recall >= self.target).then_some(ef);
        self.measurement_failed = false;
        self.observation_revision = self.observation_revision.wrapping_add(1);
    }
}

#[derive(Default)]
pub(super) struct RecallState {
    generation: u64,
    calibration: Option<Calibration>,
    pub(super) monitor: Arc<MonitorConfig>,
}

impl std::fmt::Debug for RecallState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecallState")
            .field("generation", &self.generation)
            .field("calibrated", &self.calibration.is_some())
            .finish()
    }
}

impl RecallState {
    pub(super) fn with_monitor(monitor: Arc<MonitorConfig>) -> Self {
        Self {
            monitor,
            ..Self::default()
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        // Retain only enough state to distinguish stale evidence from absent
        // evidence. In-flight calibration also compares the captured generation.
        if let Some(calibration) = &mut self.calibration {
            calibration.clear_observation();
            // A changed corpus needs new registration. In-flight work owns
            // its Arc, but inactive stale evidence must release its admission.
            calibration.validation = None;
        }
    }

    fn eligible_ef(&self, k: usize, target: f32, now: Instant) -> Option<usize> {
        let freshness = self.monitor.mode().freshness_limit()?;
        self.calibration
            .as_ref()
            .filter(|c| {
                c.generation == self.generation
                    && c.k == k
                    && c.target == target
                    && c.validation.is_some()
                    && !c.measurement_failed
                    && c.observed_at
                        .is_some_and(|at| now.saturating_duration_since(at) <= freshness)
            })
            .and_then(|c| c.eligible_ef)
    }
}

pub(super) fn resolve(
    collection: &Collection,
    k: usize,
    explicit_ef: Option<u32>,
    target: Option<f32>,
    calibration_scope: bool,
) -> (f32, usize) {
    resolve_at(
        collection,
        k,
        explicit_ef,
        target,
        calibration_scope,
        Instant::now(),
    )
}

fn resolve_at(
    collection: &Collection,
    k: usize,
    explicit_ef: Option<u32>,
    target: Option<f32>,
    calibration_scope: bool,
    now: Instant,
) -> (f32, usize) {
    #[cfg(any(test, feature = "benchmark-internals"))]
    let requested_target = target;
    let target = target
        .or(collection.config.recall_sla)
        .unwrap_or(crate::h2qg::DEFAULT_RECALL_TARGET);
    let validated_ef = calibration_scope
        .then(|| collection.recall.eligible_ef(k, target, now))
        .flatten();
    let resolved = (
        target,
        resolve_ef(
            &collection.config,
            collection.live_points(),
            k,
            explicit_ef,
            target,
            validated_ef,
        ),
    );
    #[cfg(any(test, feature = "benchmark-internals"))]
    if super::benchmark_recall::is_armed() {
        super::benchmark_recall::record(super::BenchmarkPolicyReceipt {
            generation: collection.recall.generation,
            k,
            point_count: collection.live_points(),
            vector_dim: collection.config.vector_dim,
            requested_target,
            configured_sla: collection.config.recall_sla,
            requested_ef: explicit_ef,
            configured_ef: collection.config.hnsw_ef_search,
            target_source: if requested_target.is_some() {
                "request"
            } else if collection.config.recall_sla.is_some() {
                "collection_sla"
            } else {
                "engine_default"
            },
            ef_source: if explicit_ef.is_some() {
                "request"
            } else if collection.config.hnsw_ef_search.is_some_and(|ef| ef != 0) {
                "collection_config"
            } else if validated_ef.is_some() {
                "held_out_validated"
            } else {
                "static_heuristic"
            },
            resolved_target: resolved.0,
            resolved_ef: resolved.1,
            calibration_scope,
            calibration_eligible: validated_ef.is_some(),
            calibration_reason: if validated_ef.is_some() {
                None
            } else {
                benchmark_eligibility_reason(&collection.recall, k, target, calibration_scope, now)
                    // Monitor configuration is atomic and may change outside the
                    // collection guard. Never invent eligibility from a later read.
                    .or(Some("no_eligible_point_at_resolution"))
            },
            validated_ef,
        });
    }
    resolved
}

#[cfg(any(test, feature = "benchmark-internals"))]
pub(super) fn benchmark_generation(collection: &Collection) -> u64 {
    collection.recall.generation
}

#[cfg(any(test, feature = "benchmark-internals"))]
fn benchmark_eligibility_reason(
    state: &RecallState,
    k: usize,
    target: f32,
    scope: bool,
    now: Instant,
) -> Option<&'static str> {
    if !scope {
        return Some("scope_excluded");
    }
    let Some(freshness) = state.monitor.mode().freshness_limit() else {
        return Some("monitoring_disabled");
    };
    let Some(calibration) = &state.calibration else {
        return Some("no_held_out_queries");
    };
    if calibration.generation != state.generation {
        return Some("stale_generation");
    }
    if calibration.k != k {
        return Some("k_mismatch");
    }
    if calibration.target != target {
        return Some("target_mismatch");
    }
    if calibration.validation.is_none() {
        return Some("no_held_out_queries");
    }
    if calibration.measurement_failed {
        return Some("measurement_failed");
    }
    let Some(at) = calibration.observed_at else {
        return Some("no_observation");
    };
    if now.saturating_duration_since(at) > freshness {
        return Some("evidence_expired");
    }
    calibration
        .eligible_ef
        .is_none()
        .then_some("validation_below_target")
}

fn resolve_ef(
    config: &CollectionConfig,
    count: usize,
    k: usize,
    explicit: Option<u32>,
    target: f32,
    validated_ef: Option<usize>,
) -> usize {
    explicit
        .or(config.hnsw_ef_search.filter(|v| *v != 0))
        .map(|v| v as usize)
        .or(validated_ef)
        .unwrap_or_else(|| {
            // A requested target is not evidence that a cheaper policy meets it.
            // Keep the existing targetless operating point until held-out
            // validation authorizes savings; preserve stricter estimates too.
            let requested =
                crate::h2qg::ef_search_for_recall_target(k, target, count, config.vector_dim);
            let baseline = crate::h2qg::ef_search_for_recall_target(
                k,
                crate::h2qg::DEFAULT_RECALL_TARGET,
                count,
                config.vector_dim,
            );
            requested.max(baseline)
        })
        .max(k)
}

fn approximate(collection: &Collection) -> bool {
    collection.global_backend().is_some()
        || collection.streamer.hnsw.is_some()
        || collection
            .sealing
            .as_ref()
            .is_some_and(|s| s.hnsw.is_some())
        || collection
            .searchers
            .iter()
            .any(|s| s.index.as_backend().is_some())
}

fn report(collection: &Collection, k: usize) -> RecallStatusReport {
    report_at(collection, k, Instant::now())
}

fn report_at(collection: &Collection, k: usize, now: Instant) -> RecallStatusReport {
    let (target, ef) = resolve_at(collection, k, None, None, true, now);
    let monitoring = collection.recall.monitor.mode();
    let freshness_limit = monitoring.freshness_limit();
    let mut result = RecallStatusReport {
        health: RecallHealth::Unverified,
        reason: Some(RecallUnverifiedReason::NoHeldOutQueries),
        generation: collection.recall.generation,
        k,
        metric: collection.config.metric,
        recall_target: target,
        active_ef: ef,
        observed_recall: None,
        evidence_age: None,
        validation_queries: 0,
        ef_search_needed: None,
        monitoring,
        freshness_limit,
        last_measurement: None,
    };
    if let Some(calibration) = &collection.recall.calibration {
        if let Some(((ef_search, recall), at)) = calibration.observed.zip(calibration.observed_at) {
            result.last_measurement = Some(RecallObservation {
                generation: calibration.generation,
                k: calibration.k,
                metric: calibration.metric,
                recall_target: calibration.target,
                ef_search,
                recall,
                validation_queries: calibration.validation_queries,
                evidence_age: now.saturating_duration_since(at),
                health: if recall >= calibration.target {
                    RecallHealth::Healthy
                } else {
                    RecallHealth::Breached
                },
            });
        }
        result.validation_queries = calibration
            .validation
            .as_ref()
            .map_or(0, |v| v.vectors.len());
    }
    if monitoring == RecallMonitoring::Disabled {
        result.reason = Some(RecallUnverifiedReason::MonitoringDisabled);
        return result;
    }
    if collection.live_points() == 0 {
        result.reason = Some(RecallUnverifiedReason::EmptyCollection);
        return result;
    }
    let Some(calibration) = &collection.recall.calibration else {
        return result;
    };
    if calibration.generation != collection.recall.generation {
        result.reason = Some(RecallUnverifiedReason::StaleGeneration);
        return result;
    }
    if calibration.validation.is_none() {
        return result;
    }
    if calibration.measurement_failed {
        result.reason = Some(RecallUnverifiedReason::MeasurementFailed);
        return result;
    }
    let Some((observed, at)) = calibration.observed.zip(calibration.observed_at) else {
        result.reason = Some(RecallUnverifiedReason::PolicyNotMeasured);
        return result;
    };
    if freshness_limit.is_none_or(|limit| now.saturating_duration_since(at) > limit) {
        result.reason = Some(RecallUnverifiedReason::EvidenceExpired);
        return result;
    }
    if calibration.k != k || calibration.target != target || observed.0 != ef {
        result.reason = Some(RecallUnverifiedReason::PolicyNotMeasured);
        return result;
    }
    result.health = if observed.1 >= target {
        RecallHealth::Healthy
    } else {
        RecallHealth::Breached
    };
    result.reason = None;
    result.observed_recall = Some(observed.1);
    result.evidence_age = Some(now.saturating_duration_since(at));
    result.ef_search_needed = collection.recall.eligible_ef(k, target, now);
    result
}

fn validate_count(k: usize, queries: usize) -> Result<()> {
    if !(1..=super::MAX_SEARCH_K).contains(&k) || !(1..=MAX_PROBES).contains(&queries) {
        return Err(GaussError::InvalidRequest(format!(
            "recall calibration requires k in 1..={} and queries in 1..={MAX_PROBES}",
            super::MAX_SEARCH_K
        )));
    }
    Ok(())
}

fn query_key(vector: &[f32]) -> Vec<u32> {
    vector
        .iter()
        .map(|v| if *v == 0.0 { 0 } else { v.to_bits() })
        .collect()
}

fn validate_queries(
    config: &CollectionConfig,
    queries: &[Vec<f32>],
    seen: &mut HashSet<Vec<u32>>,
) -> Result<()> {
    for query in queries {
        if query.len() != config.vector_dim {
            return Err(GaussError::DimensionMismatch {
                expected: config.vector_dim,
                actual: query.len(),
            });
        }
        if query.iter().any(|v| !v.is_finite())
            || (config.metric == crate::DistanceMetric::Cosine && query.iter().all(|v| *v == 0.0))
        {
            return Err(GaussError::InvalidRequest(
                "recall probes must be finite; cosine probes require a nonzero norm".into(),
            ));
        }
        if !seen.insert(query_key(query)) {
            return Err(GaussError::InvalidRequest(
                "recall fitting and validation queries must be distinct".into(),
            ));
        }
    }
    Ok(())
}

fn guard(db: &Db, started: Instant) -> Result<()> {
    db.require_recall_scope()?;
    if started.elapsed() > MAX_DURATION || db.build_lifecycle.is_cancelled() {
        return Err(GaussError::ResourceExhausted(
            "recall calibration exceeded its maintenance deadline or was cancelled".into(),
        ));
    }
    Ok(())
}

struct OracleSnapshot {
    ids: Vec<String>,
    generation: u64,
    metric: crate::DistanceMetric,
    dim: usize,
    _memory: MetadataCharge,
}

impl OracleSnapshot {
    fn capture(collection: &Collection) -> Result<Self> {
        let bytes = collection.id_index.keys().try_fold(0_u64, |bytes, id| {
            bytes
                .checked_add((id.len() + std::mem::size_of::<String>()) as u64)
                .ok_or_else(|| GaussError::ResourceExhausted("recall ID snapshot overflow".into()))
        })?;
        let mut memory = MetadataCharge::default();
        memory.prepare(bytes)?;
        Ok(Self {
            ids: collection.id_index.keys().cloned().collect(),
            generation: collection.recall.generation,
            metric: collection.config.metric,
            dim: collection.config.vector_dim,
            _memory: memory,
        })
    }
}

/// Only IDs are snapshotted for the corpus. Each bounded vector chunk is copied
/// under a read guard; all distance work runs after releasing it. Any mutation
/// invalidates the whole measurement instead of mixing two corpus generations.
#[allow(clippy::too_many_arguments)]
fn oracle(
    db: &Db,
    coll: &parking_lot::RwLock<Collection>,
    snapshot: &OracleSnapshot,
    queries: &[Vec<f32>],
    k: usize,
    reject_stored_queries: bool,
    started: Instant,
    mut after_chunk: impl FnMut() -> Result<()>,
) -> Result<Vec<HashSet<String>>> {
    const CHUNK: usize = 128;
    let keys: HashSet<_> = queries.iter().map(|q| query_key(q)).collect();
    let mut best: Vec<Vec<(f32, String)>> =
        (0..queries.len()).map(|_| Vec::with_capacity(k)).collect();
    let mut chunk_memory = MetadataCharge::default();
    chunk_memory.prepare(
        (CHUNK * (snapshot.dim * std::mem::size_of::<f32>() + std::mem::size_of::<Vec<f32>>()))
            as u64,
    )?;
    for ids in snapshot.ids.chunks(CHUNK) {
        guard(db, started)?;
        let vectors = {
            let collection = coll.read();
            if collection.recall.generation != snapshot.generation {
                return Err(GaussError::ResourceExhausted(
                    "recall oracle invalidated by collection/index mutation".into(),
                ));
            }
            let visibility = collection.overlay_read_state();
            let resolver = super::CollectionReadResolver {
                collection: &collection,
                state: &visibility,
            };
            ids.iter()
                .map(|id| {
                    resolver
                        .resolve_vector(id, None)?
                        .map(|vector| vector.to_vec())
                        .ok_or_else(|| {
                            GaussError::ResourceExhausted(
                                "recall snapshot point disappeared".into(),
                            )
                        })
                })
                .collect::<Result<Vec<_>>>()?
        };
        after_chunk()?;
        for (id, vector) in ids.iter().zip(&vectors) {
            if reject_stored_queries && keys.contains(&query_key(vector)) {
                return Err(GaussError::InvalidRequest(
                    "held-out recall query equals a stored vector".into(),
                ));
            }
            for (query, top) in queries.iter().zip(&mut best) {
                let score = snapshot.metric.score(query, vector)?;
                if !score.is_finite() {
                    return Err(GaussError::InvalidRequest(
                        "nonfinite recall oracle score".into(),
                    ));
                }
                let position = top.partition_point(|(other, other_id)| {
                    let order = other.total_cmp(&score);
                    order.is_gt() || (order.is_eq() && other_id < id)
                });
                if position < k {
                    top.insert(position, (score, id.clone()));
                    top.truncate(k);
                }
            }
        }
    }
    if coll.read().recall.generation != snapshot.generation {
        return Err(GaussError::ResourceExhausted(
            "recall oracle invalidated before completion".into(),
        ));
    }
    if best.iter().any(Vec::is_empty) {
        return Err(GaussError::InvalidRequest(
            "recall cannot be measured on an empty collection".into(),
        ));
    }
    Ok(best
        .into_iter()
        .map(|top| top.into_iter().map(|(_, id)| id).collect())
        .collect())
}

#[allow(clippy::too_many_arguments)]
fn measure(
    db: &Db,
    name: &str,
    generation: u64,
    queries: &[Vec<f32>],
    exact: &[HashSet<String>],
    k: usize,
    ef: usize,
    started: Instant,
) -> Result<f32> {
    let ef = u32::try_from(ef)
        .map_err(|_| GaussError::InvalidRequest("recall ef exceeds protocol range".into()))?;
    let mut matches = 0;
    let mut expected = 0;
    for (query, gold) in queries.iter().zip(exact) {
        guard(db, started)?;
        let remaining_ms = MAX_DURATION
            .saturating_sub(started.elapsed())
            .as_millis()
            .min(30_000) as u64;
        let response = db.search_excluding(
            name,
            SearchRequest {
                graph: None,
                vector: query.clone(),
                vector_name: None,
                k,
                filter: None,
                budget_ms: Some(remaining_ms.max(1)),
                consistency: None,
                ef_search: Some(ef),
                recall_target: None,
                with_payload: Some(false),
            },
            &HashSet::new(),
            None,
        )?;
        guard(db, started)?;
        if response.degraded {
            return Err(GaussError::ResourceExhausted(
                "recall search did not complete within the measurement budget".into(),
            ));
        }
        let ids: HashSet<_> = response.hits.iter().map(|hit| hit.id.as_str()).collect();
        if ids.len() != response.hits.len() {
            return Err(GaussError::InvalidRequest(
                "duplicate IDs in recall measurement".into(),
            ));
        }
        matches += gold.iter().filter(|id| ids.contains(id.as_str())).count();
        expected += gold.len();
        if db.get_coll(name)?.read().recall.generation != generation {
            return Err(GaussError::ResourceExhausted(
                "recall calibration invalidated by collection/index mutation".into(),
            ));
        }
    }
    Ok(matches as f32 / expected as f32)
}

fn memory(queries: usize, dim: usize, k: usize) -> Result<MetadataCharge> {
    let bytes = queries
        .checked_mul(
            dim.saturating_mul(16)
                .saturating_add(k.saturating_mul(super::MAX_POINT_ID_BYTES + 128))
                .saturating_add(256),
        )
        .and_then(|v| v.checked_mul(3))
        .ok_or_else(|| {
            GaussError::ResourceExhausted("recall evidence allocation overflow".into())
        })?;
    let mut charge = MetadataCharge::default();
    charge.prepare(bytes as u64)?;
    Ok(charge)
}

impl Db {
    /// Bind freshness to the existing server monitor cadence. Zero explicitly
    /// disables current health; manual embedded use defaults to 1800+60 seconds.
    pub fn configure_recall_monitor_interval_secs(&self, interval_seconds: u64) {
        self.recall_monitor
            .interval_seconds
            .store(interval_seconds, Ordering::Release);
        self.recall_monitor
            .configured
            .store(true, Ordering::Release);
    }

    pub(super) fn require_recall_scope(&self) -> Result<()> {
        if self.tenant_enforcement().blocks() {
            return Err(crate::security::SecurityError::Forbidden.into());
        }
        Ok(())
    }

    /// Fit on external queries, then validate the selected default policy on a
    /// disjoint external set. Both sets must exclude stored vectors. This API
    /// carries no persisted format. The caller is responsible for representative,
    /// independently collected query sets; rejecting exact overlap alone cannot
    /// prove statistical independence or workload representativeness.
    pub fn calibrate_collection_with_queries(
        &self,
        name: &str,
        k: usize,
        fitting: &[Vec<f32>],
        validation: &[Vec<f32>],
    ) -> Result<RecallCalibrationReport> {
        self.require_recall_scope()?;
        let _lifecycle = self.lifecycle_gate.read();
        validate_count(k, fitting.len())?;
        validate_count(k, validation.len())?;
        self.calibrate_queries(name, k, fitting, Some(validation))
    }

    pub(super) fn calibrate_sampled(
        &self,
        name: &str,
        k: usize,
        samples: usize,
    ) -> Result<Vec<(usize, f32)>> {
        self.require_recall_scope()?;
        validate_count(k, samples)?;
        let coll = self.get_coll(name)?;
        let collection = coll.read();
        let _memory = memory(samples, collection.config.vector_dim, k)?;
        let stride = (collection.live_points() / samples).max(1);
        let visibility = collection.overlay_read_state();
        let resolver = super::CollectionReadResolver {
            collection: &collection,
            state: &visibility,
        };
        let queries = collection
            .id_index
            .keys()
            .enumerate()
            .filter(|(i, _)| i % stride == 0)
            .take(samples)
            .map(|(_, id)| {
                resolver
                    .resolve_vector(id, None)?
                    .map(|vector| vector.to_vec())
                    .ok_or_else(|| GaussError::ResourceExhausted("recall probe disappeared".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        drop(collection);
        if queries.is_empty() {
            return Err(GaussError::InvalidRequest(
                "recall calibration needs nonempty data".into(),
            ));
        }
        Ok(self.calibrate_queries(name, k, &queries, None)?.curve)
    }

    fn calibrate_queries(
        &self,
        name: &str,
        k: usize,
        fitting: &[Vec<f32>],
        validation: Option<&[Vec<f32>]>,
    ) -> Result<RecallCalibrationReport> {
        let _admission = self.maintenance_barrier.read();
        let mut operation_metrics = super::OperationGuard::start("calibrate");
        let started = Instant::now();
        let coll = self.get_coll(name)?;
        let collection = coll.read();
        let config = collection.config.clone();
        let generation = collection.recall.generation;
        let previous_token = collection
            .recall
            .calibration
            .as_ref()
            .and_then(Calibration::observation_token);
        let count = collection.live_points();
        let _memory = memory(
            fitting.len() + validation.map_or(0, <[Vec<f32>]>::len),
            config.vector_dim,
            k,
        )?;
        if let Some(validation) = validation {
            let mut seen = HashSet::new();
            validate_queries(&config, fitting, &mut seen)?;
            validate_queries(&config, validation, &mut seen)?;
        }
        let snapshot = OracleSnapshot::capture(&collection)?;
        let target = config
            .recall_sla
            .unwrap_or(crate::h2qg::DEFAULT_RECALL_TARGET);
        let mut efs = if approximate(&collection) {
            vec![
                k.max(16),
                k.saturating_mul(2).max(16),
                k.saturating_mul(4).max(16),
                k.saturating_mul(8).max(16),
                k.saturating_mul(16).max(16),
            ]
        } else {
            vec![k]
        };
        if approximate(&collection) {
            for level in [0.95, 0.97, 0.99, target] {
                // Fitting still explores the former lower-cost estimates.
                // The serving guard must not remove candidates before they
                // can be independently validated.
                let estimate = config
                    .hnsw_ef_search
                    .filter(|ef| *ef != 0)
                    .map(|ef| ef as usize)
                    .unwrap_or_else(|| {
                        crate::h2qg::ef_search_for_recall_target(k, level, count, config.vector_dim)
                    });
                efs.push(estimate.max(k));
            }
            efs.push(resolve(&collection, k, None, None, true).1);
        }
        efs.sort_unstable();
        efs.dedup();
        drop(collection);
        let fitting_gold = oracle(
            self,
            &coll,
            &snapshot,
            fitting,
            k,
            validation.is_some(),
            started,
            || Ok(()),
        )?;
        let validation_gold = validation
            .map(|queries| oracle(self, &coll, &snapshot, queries, k, true, started, || Ok(())))
            .transpose()?;
        let mut curve = Vec::with_capacity(efs.len());
        for ef in efs {
            curve.push((
                ef,
                measure(
                    self,
                    name,
                    generation,
                    fitting,
                    &fitting_gold,
                    k,
                    ef,
                    started,
                )?,
            ));
        }
        let selected = resolve_ef(
            &config,
            count,
            k,
            None,
            target,
            ef_search_from_curve(&curve, target),
        );
        let observed = validation
            .zip(validation_gold.as_ref())
            .map(|(queries, gold)| {
                measure(self, name, generation, queries, gold, k, selected, started)
            })
            .transpose()?;
        if let Some(recall) = observed {
            let audited = self.audit_success("recall_calibration_measurement", Some(name), serde_json::json!({
                "generation": generation, "k": k, "metric": config.metric,
                "recall_target": target, "ef_search": selected, "recall": recall,
                "fitting_queries": fitting.len(), "validation_queries": validation.map_or(0, <[Vec<f32>]>::len),
                "measured_health": if recall >= target { "healthy" } else { "breached" },
            }));
            if let Err(error) = audited {
                let mut collection = coll.write();
                if let Some(token) = previous_token
                    && let Some(calibration) = &mut collection.recall.calibration
                    && calibration.matches_observation(&token)
                {
                    calibration.clear_observation();
                }
                return Err(error);
            }
        }
        let held_out = validation
            .map(|queries| -> Result<_> {
                let memory = memory(queries.len(), config.vector_dim, k)?;
                Ok(Arc::new(ValidationQueries {
                    vectors: queries.to_vec(),
                    _memory: memory,
                }))
            })
            .transpose()?;
        guard(self, started)?;
        let mut collection = coll.write();
        if collection.recall.generation != generation {
            return Err(GaussError::ResourceExhausted(
                "recall calibration invalidated before publication".into(),
            ));
        }
        if held_out.is_some() {
            collection.recall.calibration = Some(Calibration {
                generation,
                k,
                target,
                metric: config.metric,
                validation_queries: validation.map_or(0, <[Vec<f32>]>::len),
                eligible_ef: observed.filter(|r| *r >= target).map(|_| selected),
                measurement_failed: false,
                validation: held_out,
                observed: observed.map(|r| (selected, r)),
                observed_at: observed.map(|_| Instant::now()),
                observation_revision: 0,
            });
        }
        operation_metrics.succeed();
        Ok(RecallCalibrationReport {
            curve,
            validation: report(&collection, k),
        })
    }

    /// Read cached evidence. Stale or absent evidence is never a healthy SLA.
    pub fn recall_status(&self, name: &str, k: usize) -> Result<RecallStatusReport> {
        self.require_recall_scope()?;
        let _lifecycle = self.lifecycle_gate.read();
        validate_count(k, 1)?;
        Ok(report(&self.get_coll(name)?.read(), k))
    }

    /// Re-measure the current resolver policy against registered held-out
    /// queries. A generation change requires fresh fitting/validation; this
    /// does not silently train a new policy using the validation partition.
    pub fn check_recall_status(&self, name: &str, k: usize) -> Result<RecallStatusReport> {
        let _lifecycle = self.lifecycle_gate.read();
        self.check_recall_status_unguarded(name, k)
    }

    pub(super) fn check_recall_status_unguarded(
        &self,
        name: &str,
        k: usize,
    ) -> Result<RecallStatusReport> {
        self.check_recall_status_with_hook(name, k, || Ok(()))
    }

    fn check_recall_status_with_hook(
        &self,
        name: &str,
        k: usize,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<RecallStatusReport> {
        self.require_recall_scope()?;
        validate_count(k, 1)?;
        let coll = self.get_coll(name)?;
        let token = coll
            .read()
            .recall
            .calibration
            .as_ref()
            .and_then(Calibration::observation_token);
        let result = self.measure_recall_status(name, k, token.as_ref(), before_publish);
        if result.is_err()
            && let Some(token) = token
        {
            let mut collection = coll.write();
            if let Some(calibration) = &mut collection.recall.calibration
                && calibration.matches_observation(&token)
            {
                calibration.clear_observation();
            }
        }
        result
    }

    fn measure_recall_status(
        &self,
        name: &str,
        k: usize,
        token: Option<&ObservationToken>,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<RecallStatusReport> {
        let _admission = self.maintenance_barrier.read();
        let started = Instant::now();
        let coll = self.get_coll(name)?;
        let collection = coll.read();
        let initial = report(&collection, k);
        if initial.health == RecallHealth::Unverified
            && (!matches!(
                initial.reason,
                Some(
                    RecallUnverifiedReason::PolicyNotMeasured
                        | RecallUnverifiedReason::MeasurementFailed
                        | RecallUnverifiedReason::EvidenceExpired
                )
            ) || collection
                .recall
                .calibration
                .as_ref()
                .is_none_or(|c| c.k != k))
        {
            return Ok(initial);
        }
        let token = token
            .filter(|token| {
                collection
                    .recall
                    .calibration
                    .as_ref()
                    .is_some_and(|calibration| calibration.matches_observation(token))
            })
            .ok_or_else(|| {
                GaussError::ResourceExhausted("recall evidence changed before measurement".into())
            })?;
        let validation = Arc::clone(&token.validation);
        let _memory = memory(validation.vectors.len(), collection.config.vector_dim, k)?;
        let snapshot = OracleSnapshot::capture(&collection)?;
        drop(collection);
        let gold = oracle(
            self,
            &coll,
            &snapshot,
            &validation.vectors,
            k,
            true,
            started,
            || Ok(()),
        )?;
        let observed = measure(
            self,
            name,
            initial.generation,
            &validation.vectors,
            &gold,
            k,
            initial.active_ef,
            started,
        )?;
        before_publish()?;
        guard(self, started)?;
        self.audit_success("recall_validation_measurement", Some(name), serde_json::json!({
            "generation": initial.generation, "k": k, "metric": initial.metric,
            "recall_target": initial.recall_target, "ef_search": initial.active_ef,
            "recall": observed, "validation_queries": validation.vectors.len(),
            "measured_health": if observed >= initial.recall_target { "healthy" } else { "breached" },
        }))?;
        let mut collection = coll.write();
        if collection.recall.generation != initial.generation {
            return Err(GaussError::ResourceExhausted(
                "recall validation invalidated before publication".into(),
            ));
        }
        let calibration = collection
            .recall
            .calibration
            .as_mut()
            .filter(|calibration| calibration.matches_observation(token))
            .ok_or_else(|| {
                GaussError::ResourceExhausted("recall evidence changed before publication".into())
            })?;
        calibration.record_observation(initial.active_ef, observed);
        Ok(report(&collection, k))
    }
}

impl RecallStatusReport {
    pub(super) fn drift(&self) -> Option<RecallDriftReport> {
        (self.health == RecallHealth::Breached).then(|| RecallDriftReport {
            sla: self.recall_target,
            active_ef: self.active_ef,
            observed_recall_at_active_ef: self.observed_recall.expect("measured breach"),
            ef_search_needed: self.ef_search_needed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DistanceMetric, Point};

    fn fixture() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path()).unwrap();
        db.create_collection(CollectionConfig {
            name: "policy".into(),
            vector_dim: 2,
            metric: DistanceMetric::L2,
            shards: 1,
            replicas: 1,
            quantization: None,
            payload_schema: Default::default(),
            named_vector_dims: Default::default(),
            hnsw_m: None,
            hnsw_ef_construction: None,
            hnsw_ef_search: None,
            recall_sla: Some(0.95),
            index_kind: None,
            streamer_max_bytes: 0,
            max_vector_norm: None,
            max_sparse_nnz: None,
            max_sparse_weight: None,
            text_analyzer: Default::default(),
        })
        .unwrap();
        db.upsert(
            "policy",
            (0..100)
                .map(|i| Point {
                    id: format!("p{i}"),
                    vector: vec![i as f32, 1.0],
                    vectors: Default::default(),
                    sparse_vector: None,
                    payload: serde_json::Value::Null,
                })
                .collect(),
        )
        .unwrap();
        (dir, db)
    }

    fn evidence(collection: &mut Collection, observed: (usize, f32)) {
        collection.recall.calibration = Some(Calibration {
            generation: collection.recall.generation,
            k: 10,
            target: 0.95,
            metric: collection.config.metric,
            validation_queries: 1,
            eligible_ef: (observed.1 >= 0.95).then_some(observed.0),
            measurement_failed: false,
            validation: Some(Arc::new(ValidationQueries {
                vectors: vec![vec![0.25, 1.0]],
                _memory: MetadataCharge::default(),
            })),
            observed: Some(observed),
            observed_at: Some(Instant::now()),
            observation_revision: 0,
        });
    }

    #[test]
    fn unverified_targets_cannot_reduce_the_existing_engine_baseline() {
        let (_dir, db) = fixture();
        let mut config = db.get_coll("policy").unwrap().read().config.clone();
        for (count, dimension) in [
            (12_000, 64),
            (1_183_514, 100),
            (9_990_000, 96),
            (1_000_000, 960),
        ] {
            config.vector_dim = dimension;
            for k in [1, 10, 100] {
                let baseline = crate::h2qg::ef_search_for_recall_target(
                    k,
                    crate::h2qg::DEFAULT_RECALL_TARGET,
                    count,
                    dimension,
                );
                for target in [0.5, 0.8, 0.95] {
                    assert!(resolve_ef(&config, count, k, None, target, None) >= baseline);
                }
                for target in [crate::h2qg::DEFAULT_RECALL_TARGET, 0.99, 1.0] {
                    assert_eq!(
                        resolve_ef(&config, count, k, None, target, None),
                        crate::h2qg::ef_search_for_recall_target(k, target, count, dimension),
                        "existing default and stricter requests must not change"
                    );
                }
                assert_eq!(
                    resolve_ef(&config, count, k, None, 0.95, Some(k)),
                    k,
                    "eligible measured policies may authorize less work"
                );
            }
        }
    }

    #[test]
    fn curve_matches_k_scope_and_generation_and_explicit_precedence() {
        let (_dir, db) = fixture();
        let coll = db.get_coll("policy").unwrap();
        let mut collection = coll.write();
        evidence(&mut collection, (20, 0.96));
        assert_eq!(resolve(&collection, 10, None, None, true), (0.95, 20));
        assert_eq!(resolve(&collection, 10, Some(1), None, true).1, 10);
        assert_eq!(
            resolve(&collection, 10, None, Some(0.80), true).1,
            resolve_ef(&collection.config, 100, 10, None, 0.80, None),
            "sealed routing changes with target, so an unmeasured target cannot borrow the curve"
        );
        let static_k10 = resolve_ef(&collection.config, 100, 10, None, 0.95, None);
        assert_eq!(resolve(&collection, 10, None, None, false).1, static_k10);
        let static_k20 = resolve_ef(&collection.config, 100, 20, None, 0.95, None);
        assert_eq!(resolve(&collection, 20, None, None, true).1, static_k20);
        assert_eq!(
            report(&collection, 20).reason,
            Some(RecallUnverifiedReason::PolicyNotMeasured)
        );
        collection.recall.invalidate();
        assert_eq!(resolve(&collection, 10, None, None, true).1, static_k10);
        assert_eq!(
            report(&collection, 10).reason,
            Some(RecallUnverifiedReason::StaleGeneration)
        );
    }

    #[test]
    fn unknown_policy_is_not_interpolated_and_unattained_target_is_a_breach() {
        let (_dir, db) = fixture();
        let coll = db.get_coll("policy").unwrap();
        let mut collection = coll.write();
        collection.config.hnsw_ef_search = Some(512);
        evidence(&mut collection, (160, 0.8));
        let unknown = report(&collection, 10);
        assert_eq!(unknown.health, RecallHealth::Unverified);
        assert_eq!(
            unknown.reason,
            Some(RecallUnverifiedReason::PolicyNotMeasured)
        );
        assert_eq!(
            unknown.observed_recall, None,
            "must not claim ef160 recall was observed at ef512"
        );
        collection.recall.calibration.as_mut().unwrap().observed = Some((512, 0.85));
        let breach = report(&collection, 10);
        assert_eq!(breach.health, RecallHealth::Breached);
        assert_eq!(breach.active_ef, 512);
        assert_eq!(breach.observed_recall, Some(0.85));
        assert_eq!(
            breach.ef_search_needed, None,
            "none means no independently validated alternative"
        );
    }

    #[test]
    fn real_measurement_recovers_from_a_previous_breach_without_training_on_validation() {
        let (_dir, db) = fixture();
        let fitting = vec![vec![5.25, 1.0], vec![20.25, 1.0]];
        let validation = vec![vec![40.25, 1.0], vec![70.25, 1.0]];
        let calibrated = db
            .calibrate_collection_with_queries("policy", 10, &fitting, &validation)
            .unwrap();
        let coll = db.get_coll("policy").unwrap();
        // Simulate a previous low-quality observation, not a mutation or a new
        // policy. The monitor must replace it using freshly served results.
        coll.write()
            .recall
            .calibration
            .as_mut()
            .unwrap()
            .record_observation(calibrated.validation.active_ef, 0.5);
        assert_eq!(
            db.recall_status("policy", 10).unwrap().health,
            RecallHealth::Unverified
        );
        assert_eq!(
            db.recall_status("policy", 10)
                .unwrap()
                .last_measurement
                .unwrap()
                .health,
            RecallHealth::Breached
        );
        let recovered = db.check_recall_status("policy", 10).unwrap();
        assert_eq!(recovered.health, RecallHealth::Healthy);
        assert_eq!(recovered.observed_recall, Some(1.0));
        assert_ne!(
            recovered.active_ef, calibrated.validation.active_ef,
            "the rejected lower operating point must stay quarantined"
        );
        assert_eq!(
            coll.read().recall.calibration.as_ref().unwrap().eligible_ef,
            Some(recovered.active_ef)
        );
    }

    #[test]
    fn oracle_releases_read_lock_and_rejects_concurrent_mutation() {
        let (_dir, db) = fixture();
        let coll = db.get_coll("policy").unwrap();
        let snapshot = OracleSnapshot::capture(&coll.read()).unwrap();
        let writer = db.clone();
        let mut wrote = false;
        let result = oracle(
            &db,
            &coll,
            &snapshot,
            &[vec![20.25, 1.0]],
            10,
            true,
            Instant::now(),
            || {
                if !wrote {
                    wrote = true;
                    let (send, receive) = std::sync::mpsc::channel();
                    let writer = writer.clone();
                    std::thread::spawn(move || {
                        let result = writer.upsert(
                            "policy",
                            vec![Point {
                                id: "p0".into(),
                                vector: vec![200.0, 1.0],
                                vectors: Default::default(),
                                sparse_vector: None,
                                payload: serde_json::Value::Null,
                            }],
                        );
                        let _ = send.send(result);
                    });
                    receive
                        .recv_timeout(Duration::from_secs(2))
                        .expect("writer must complete while oracle computes its chunk")?;
                }
                Ok(())
            },
        );
        assert!(wrote);
        assert!(
            matches!(result, Err(GaussError::ResourceExhausted(message)) if message.contains("invalidated"))
        );
        assert_eq!(
            db.recall_status("policy", 10).unwrap().health,
            RecallHealth::Unverified
        );
    }

    #[test]
    fn oracle_snapshot_refuses_before_allocating_outside_admission() {
        let (_dir, db) = fixture();
        let coll = db.get_coll("policy").unwrap();
        crate::relational::wal_decode::with_test_storage_pool(1, |used| {
            assert!(matches!(
                OracleSnapshot::capture(&coll.read()),
                Err(GaussError::ResourceExhausted(_))
            ));
            assert_eq!(used(), 0, "refused snapshot must release admission");
        });
    }

    #[test]
    fn tenant_enforcement_refuses_collection_wide_evidence_before_read_or_audit() {
        let (dir, db) = fixture();
        let fitting = vec![vec![5.25, 1.0], vec![20.25, 1.0]];
        let validation = vec![vec![40.25, 1.0], vec![70.25, 1.0]];
        db.calibrate_collection_with_queries("policy", 10, &fitting, &validation)
            .unwrap();
        let audit_path = dir.path().join("audit/audit.jsonl");
        let audit_before = std::fs::read(&audit_path).unwrap();
        db.set_tenant_enforcement(crate::tenant::TenantEnforcement::Enforced);
        for result in [
            db.calibrate_collection("policy", 10, 8).map(|_| ()),
            db.calibrate_collection_with_queries("policy", 10, &fitting, &validation)
                .map(|_| ()),
            db.recall_status("policy", 10).map(|_| ()),
            db.check_recall_status("policy", 10).map(|_| ()),
            db.check_recall_drift("policy").map(|_| ()),
        ] {
            assert!(matches!(
                result,
                Err(GaussError::Security(
                    crate::security::SecurityError::Forbidden
                ))
            ));
        }
        assert_eq!(
            std::fs::read(audit_path).unwrap(),
            audit_before,
            "refused calls must not emit cross-tenant measurement details"
        );
    }

    #[test]
    fn failed_monitor_measurement_becomes_unknown_and_can_be_remeasured() {
        let (_dir, db) = fixture();
        let fitting = vec![vec![5.25, 1.0], vec![20.25, 1.0]];
        let validation = vec![vec![40.25, 1.0], vec![70.25, 1.0]];
        db.calibrate_collection_with_queries("policy", 10, &fitting, &validation)
            .unwrap();
        crate::relational::wal_decode::with_test_storage_pool(1, |_| {
            assert!(matches!(
                db.check_recall_status("policy", 10),
                Err(GaussError::ResourceExhausted(_))
            ));
            let status = db.recall_status("policy", 10).unwrap();
            assert_eq!(status.health, RecallHealth::Unverified);
            assert_eq!(status.observed_recall, None);
            assert_eq!(status.evidence_age, None);
        });
        let recovered = db.check_recall_status("policy", 10).unwrap();
        assert_eq!(recovered.health, RecallHealth::Healthy);
        assert_eq!(recovered.observed_recall, Some(1.0));
        assert!(recovered.evidence_age.is_some());
    }

    #[test]
    fn expiry_and_monitor_disable_quarantine_policy_but_keep_history() {
        let (_dir, db) = fixture();
        let coll = db.get_coll("policy").unwrap();
        {
            let mut collection = coll.write();
            evidence(&mut collection, (20, 0.96));
            let now = Instant::now();
            let expired = report_at(&collection, 10, now + Duration::from_secs(1861));
            assert_eq!(expired.health, RecallHealth::Unverified);
            assert_eq!(
                expired.reason,
                Some(RecallUnverifiedReason::EvidenceExpired)
            );
            assert_ne!(
                expired.active_ef, 20,
                "expired point must not route queries"
            );
            assert_eq!(
                expired.last_measurement.unwrap().health,
                RecallHealth::Healthy
            );
            assert_eq!(expired.observed_recall, None);
        }
        db.configure_recall_monitor_interval_secs(0);
        let disabled = db.recall_status("policy", 10).unwrap();
        assert_eq!(disabled.monitoring, RecallMonitoring::Disabled);
        assert_eq!(
            disabled.reason,
            Some(RecallUnverifiedReason::MonitoringDisabled)
        );
        assert_eq!(disabled.freshness_limit, None);
        assert_ne!(disabled.active_ef, 20);
        assert_eq!(
            disabled.last_measurement.unwrap().health,
            RecallHealth::Healthy
        );
        db.configure_recall_monitor_interval_secs(120);
        let enabled = db.recall_status("policy", 10).unwrap();
        assert_eq!(
            enabled.monitoring,
            RecallMonitoring::Periodic {
                interval_seconds: 120
            }
        );
        assert_eq!(enabled.freshness_limit, Some(Duration::from_secs(180)));
        assert_eq!(enabled.active_ef, 20);
        let expired = report_at(&coll.read(), 10, Instant::now() + Duration::from_secs(181));
        assert_eq!(
            expired.reason,
            Some(RecallUnverifiedReason::EvidenceExpired)
        );
    }

    #[test]
    fn invalidation_releases_stale_query_admission_after_inflight_work_drops() {
        let (_dir, db) = fixture();
        let fitting = vec![vec![5.25, 1.0], vec![20.25, 1.0]];
        let validation = vec![vec![40.25, 1.0], vec![70.25, 1.0]];
        db.calibrate_collection_with_queries("policy", 10, &fitting, &validation)
            .unwrap();
        let coll = db.get_coll("policy").unwrap();
        let token = coll
            .read()
            .recall
            .calibration
            .as_ref()
            .unwrap()
            .observation_token()
            .unwrap();
        let weak = Arc::downgrade(&token.validation);
        coll.write().recall.invalidate();
        assert!(
            coll.read()
                .recall
                .calibration
                .as_ref()
                .unwrap()
                .validation
                .is_none()
        );
        assert!(
            weak.upgrade().is_some(),
            "in-flight work keeps its own evidence alive"
        );
        drop(token);
        assert!(
            weak.upgrade().is_none(),
            "stale registration must release its memory lease"
        );
        let status = db.recall_status("policy", 10).unwrap();
        assert_eq!(status.reason, Some(RecallUnverifiedReason::StaleGeneration));
        assert_eq!(status.last_measurement.unwrap().validation_queries, 2);
    }

    #[test]
    fn concurrent_recalibration_and_newer_checks_are_not_overwritten_by_old_work() {
        // Fault injection gives a tiny, genuine HNSW path good recall near the
        // centre and poor recall at one end. Corpus and index stay unchanged
        // during each race; only the held-out evidence is replaced.
        for scenario in 0..3 {
            let (_dir, db) = fixture();
            let coll = db.get_coll("policy").unwrap();
            let graph_points: Vec<_> = coll
                .read()
                .streamer
                .points
                .values()
                .cloned()
                .map(|mut point| {
                    point.vector[0] = 99.0 - point.vector[0];
                    point
                })
                .collect();
            let wrong_graph = crate::h2qg::H2qgIndex::build_mutable_hnsw_with_params(
                &graph_points,
                2,
                Some(16),
                Some(100),
                crate::DistanceMetric::L2,
                false,
            );
            coll.write().streamer.hnsw = Some(wrong_graph);
            let fitting = vec![vec![49.25, 1.0], vec![49.75, 1.0]];
            let validation = vec![vec![49.4, 1.0], vec![49.6, 1.0]];
            let initial = db
                .calibrate_collection_with_queries("policy", 10, &fitting, &validation)
                .unwrap();
            assert_eq!(initial.validation.health, RecallHealth::Healthy);
            let original_generation = initial.validation.generation;
            let mut replacement = None;
            let old_result = db.check_recall_status_with_hook("policy", 10, || {
                let worker = db.clone();
                let (send, receive) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let result = if scenario == 2 {
                        worker.check_recall_status("policy", 10)
                    } else {
                        let fitting = vec![vec![49.35, 1.0], vec![49.65, 1.0]];
                        let validation = if scenario == 0 {
                            vec![vec![3.25, 1.0], vec![6.25, 1.0], vec![9.25, 1.0]]
                        } else {
                            vec![vec![49.45, 1.0], vec![49.55, 1.0], vec![49.5, 1.0]]
                        };
                        worker
                            .calibrate_collection_with_queries("policy", 10, &fitting, &validation)
                            .map(|report| report.validation)
                    };
                    let current = worker.get_coll("policy").unwrap();
                    let current = current.read();
                    let evidence = current.recall.calibration.as_ref().unwrap();
                    let _ =
                        send.send((result, evidence.observed_at, evidence.observation_revision));
                });
                let (result, timestamp, revision) = receive
                    .recv_timeout(Duration::from_secs(5))
                    .expect("new calibration/check must finish while older monitor waits");
                let result = result?;
                assert_eq!(
                    result.generation, original_generation,
                    "race must not rely on a corpus mutation"
                );
                if scenario == 0 {
                    assert_eq!(
                        result.last_measurement.as_ref().unwrap().health,
                        RecallHealth::Breached
                    );
                    assert_ne!(result.health, RecallHealth::Healthy);
                } else {
                    assert_eq!(result.health, RecallHealth::Healthy);
                }
                replacement = Some((result, timestamp, revision));
                if scenario > 0 {
                    Err(GaussError::ResourceExhausted(
                        "injected late failure of older monitor".into(),
                    ))
                } else {
                    Ok(())
                }
            });
            assert!(matches!(old_result, Err(GaussError::ResourceExhausted(_))));
            let (replacement, timestamp, revision) = replacement.unwrap();
            let current = db.recall_status("policy", 10).unwrap();
            assert_eq!(current.health, replacement.health);
            assert_eq!(
                current.last_measurement.as_ref().unwrap().recall,
                replacement.last_measurement.as_ref().unwrap().recall
            );
            assert_eq!(
                current
                    .last_measurement
                    .as_ref()
                    .unwrap()
                    .validation_queries,
                replacement
                    .last_measurement
                    .as_ref()
                    .unwrap()
                    .validation_queries
            );
            let collection = coll.read();
            let evidence = collection.recall.calibration.as_ref().unwrap();
            assert_eq!(
                evidence.observed_at, timestamp,
                "old work cannot reattribute its observation"
            );
            assert_eq!(
                evidence.observation_revision, revision,
                "old failure cannot clear fresh evidence"
            );
        }
    }

    #[test]
    fn zero_l2_query_is_valid_held_out_evidence() {
        let (_dir, db) = fixture();
        let report = db
            .calibrate_collection_with_queries(
                "policy",
                10,
                &[vec![0.0, 0.0], vec![20.25, 1.0]],
                &[vec![0.25, 0.0], vec![70.25, 1.0]],
            )
            .unwrap();
        assert_eq!(report.validation.health, RecallHealth::Healthy);
        assert_eq!(report.validation.observed_recall, Some(1.0));
    }

    #[test]
    fn audit_failure_does_not_publish_new_or_leave_prior_policy_eligible() {
        let (_dir, db) = fixture();
        let fitting = vec![vec![5.25, 1.0], vec![20.25, 1.0]];
        let validation = vec![vec![40.25, 1.0], vec![70.25, 1.0]];
        db.calibrate_collection_with_queries("policy", 10, &fitting, &validation)
            .unwrap();
        let coll = db.get_coll("policy").unwrap();
        let old = coll
            .read()
            .recall
            .calibration
            .as_ref()
            .unwrap()
            .observation_token()
            .unwrap();
        db.audit_writer.flush_and_shutdown().unwrap();
        let result = db.calibrate_collection_with_queries(
            "policy",
            10,
            &[vec![10.25, 1.0], vec![30.25, 1.0]],
            &[vec![50.25, 1.0], vec![80.25, 1.0]],
        );
        assert!(matches!(result, Err(GaussError::AuditUnavailable(_))));
        let status = db.recall_status("policy", 10).unwrap();
        assert_eq!(status.health, RecallHealth::Unverified);
        assert_eq!(
            status.reason,
            Some(RecallUnverifiedReason::MeasurementFailed)
        );
        let collection = coll.read();
        let calibration = collection.recall.calibration.as_ref().unwrap();
        assert!(
            Arc::ptr_eq(calibration.validation.as_ref().unwrap(), &old.validation),
            "the unaudited new evidence must not be published"
        );
        assert_eq!(calibration.eligible_ef, None);
        assert_eq!(
            status.last_measurement.unwrap().health,
            RecallHealth::Healthy,
            "historical audited observation remains distinct from current unknown health"
        );
    }
}
