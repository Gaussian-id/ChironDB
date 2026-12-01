//! Scoped, feature-only evidence for the bounded online-recall diagnosis.
//! No HTTP fields, persisted state, runtime knobs or production policy changes.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

use super::{Db, recall};
use crate::h2qg::H2qgIndex;
use crate::relational::wal_decode::MetadataCharge;
use crate::{CollectionConfig, GaussError, Result, SearchRequest, SearchResponse};

/// The decision actually made by the shared resolver during one public search.
/// Eligibility is distinct from selection: an explicit override can take
/// precedence even when independently validated evidence is eligible.
#[derive(Clone, Debug, Serialize)]
pub struct BenchmarkPolicyReceipt {
    pub generation: u64,
    pub k: usize,
    pub point_count: usize,
    pub vector_dim: usize,
    pub requested_target: Option<f32>,
    pub configured_sla: Option<f32>,
    pub requested_ef: Option<u32>,
    pub configured_ef: Option<u32>,
    pub target_source: &'static str,
    pub ef_source: &'static str,
    pub resolved_target: f32,
    pub resolved_ef: usize,
    pub calibration_scope: bool,
    pub calibration_eligible: bool,
    pub calibration_reason: Option<&'static str>,
    pub validated_ef: Option<usize>,
}

#[derive(Debug)]
pub struct BenchmarkSearchResult {
    pub response: SearchResponse,
    pub policy: BenchmarkPolicyReceipt,
}

/// A detached copy of one ready, bounded mutable graph. Drop the graph before
/// releasing its clone admission. Counts/receipt describe the capture cut;
/// they do not imply that a later search observed the same generation.
#[derive(Debug)]
pub struct BenchmarkMutableH2qgCapture {
    pub index: H2qgIndex,
    pub config: CollectionConfig,
    pub generation: u64,
    pub points: usize,
    pub build_receipt: serde_json::Value,
    pub admitted_clone_bytes: usize,
    _admission: MetadataCharge,
}

impl Drop for BenchmarkMutableH2qgCapture {
    fn drop(&mut self) {
        // Prevent moving `index` out by value and silently dropping its charge.
        // Declared field order then drops the index before the admission.
    }
}

#[derive(Default)]
struct Trace {
    receipt: Option<BenchmarkPolicyReceipt>,
    resolutions: usize,
}

thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

struct TraceGuard;

impl TraceGuard {
    fn begin() -> Result<Self> {
        TRACE.with_borrow_mut(|trace| {
            if trace.is_some() {
                return Err(GaussError::InvalidRequest(
                    "nested benchmark policy capture is not supported".into(),
                ));
            }
            *trace = Some(Trace::default());
            Ok(Self)
        })
    }

    fn finish(self) -> Result<BenchmarkPolicyReceipt> {
        let trace = TRACE.with_borrow_mut(Option::take).ok_or_else(|| {
            GaussError::InvalidRequest("benchmark policy scope disappeared".into())
        })?;
        if trace.resolutions != 1 {
            return Err(GaussError::InvalidRequest(format!(
                "benchmark search expected one actual resolver decision, observed {}",
                trace.resolutions
            )));
        }
        trace
            .receipt
            .ok_or_else(|| GaussError::InvalidRequest("benchmark resolver receipt missing".into()))
    }
}

impl Drop for TraceGuard {
    fn drop(&mut self) {
        TRACE.with_borrow_mut(|trace| *trace = None);
    }
}

pub(super) fn is_armed() -> bool {
    TRACE.with_borrow(Option::is_some)
}

/// Called under the existing collection read guard: copy primitives only.
/// Serialization and graph diagnostics happen after the public call returns.
pub(super) fn record(receipt: BenchmarkPolicyReceipt) {
    TRACE.with_borrow_mut(|trace| {
        if let Some(trace) = trace {
            trace.resolutions = trace.resolutions.saturating_add(1);
            if trace.receipt.is_none() {
                trace.receipt = Some(receipt);
            }
        }
    });
}

impl Db {
    /// Call the ordinary public embedded search and capture its actual resolver
    /// decision. Errors/panics clear the scope; exact-only paths with no resolver
    /// are explicitly unsupported rather than assigned an invented policy.
    pub fn benchmark_search_with_policy(
        &self,
        name: &str,
        request: SearchRequest,
    ) -> Result<BenchmarkSearchResult> {
        let scope = TraceGuard::begin()?;
        let response = self.search(name, request)?;
        let policy = scope.finish()?;
        Ok(BenchmarkSearchResult { response, policy })
    }

    /// Capture only the small, ready mutable fixture used by this diagnosis.
    /// The H2 preflight bounds rows/dimensions/IDs/layers/edges and clone bytes;
    /// memory admission precedes the deep clone while shape is pinned.
    pub fn benchmark_capture_mutable_h2qg(
        &self,
        name: &str,
    ) -> Result<BenchmarkMutableH2qgCapture> {
        self.require_recall_scope()?;
        let _lifecycle = self.lifecycle_gate.read();
        let coll = self.get_coll(name)?;
        let collection = coll.read();
        let points = collection.live_points();
        if !(10_000..=20_000).contains(&points)
            || collection.config.vector_dim > 128
            || collection.index_build_in_flight
            || collection.generation_build_in_flight
            || collection.sealing.is_some()
            || !collection.searchers.is_empty()
            || collection.global_backend().is_some()
            || collection.streamer.points.len() != points
            || !collection.config.payload_schema.is_empty()
            || !collection.config.named_vector_dims.is_empty()
            || collection.config.quantization.is_some()
            || self.cascade.load(Ordering::Relaxed)
            || self.intra_query_parallel.load(Ordering::Relaxed)
        {
            return Err(GaussError::InvalidRequest(
                "benchmark capture requires a ready 10K..20K default mutable f32 graph with dimension <=128 and no auxiliary schema".into(),
            ));
        }
        let index =
            collection.streamer.hnsw.as_ref().ok_or_else(|| {
                GaussError::InvalidRequest("benchmark mutable HNSW is absent".into())
            })?;
        let receipt = index.benchmark_build_receipt().ok_or_else(|| {
            GaussError::InvalidRequest("benchmark build receipt is absent".into())
        })?;
        if !receipt.available
            || receipt.current_graph_nodes != points
            || receipt.current_unique_indexed_points != points
        {
            return Err(GaussError::InvalidRequest(
                "benchmark graph receipt is incomplete or differs from visible point count".into(),
            ));
        }
        let admitted_clone_bytes = index.diagnostic_clone_size_bytes()?;
        let mut admission = MetadataCharge::default();
        admission.prepare(admitted_clone_bytes as u64)?;
        let mut index = index.clone();
        let config = collection.config.clone();
        let generation = recall::benchmark_generation(&collection);
        drop(collection);
        // Clone normally shares these atomics. Detach the known default flags
        // so later Db flag changes cannot mutate this captured search behavior.
        index.set_cascade(Arc::new(AtomicBool::new(false)));
        index.set_intra_query_parallel(Arc::new(AtomicBool::new(false)));
        let build_receipt = serde_json::to_value(receipt)
            .map_err(|error| GaussError::InvalidRequest(error.to_string()))?;
        Ok(BenchmarkMutableH2qgCapture {
            index,
            config,
            generation,
            points,
            build_receipt,
            admitted_clone_bytes,
            _admission: admission,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn receipt() -> BenchmarkPolicyReceipt {
        BenchmarkPolicyReceipt {
            generation: 7,
            k: 10,
            point_count: 12_000,
            vector_dim: 64,
            requested_target: Some(0.95),
            configured_sla: None,
            requested_ef: None,
            configured_ef: None,
            target_source: "request",
            ef_source: "static_heuristic",
            resolved_target: 0.95,
            resolved_ef: 60,
            calibration_scope: true,
            calibration_eligible: false,
            calibration_reason: Some("no_held_out_queries"),
            validated_ef: None,
        }
    }

    #[test]
    fn resolver_capture_is_scoped_and_rejects_missing_or_multiple_decisions() {
        record(receipt());
        assert!(!is_armed());
        assert!(TraceGuard::begin().unwrap().finish().is_err());
        assert!(!is_armed());
        let scope = TraceGuard::begin().unwrap();
        record(receipt());
        assert!(TraceGuard::begin().is_err());
        assert_eq!(scope.finish().unwrap().resolved_ef, 60);
        assert!(!is_armed());
        let scope = TraceGuard::begin().unwrap();
        record(receipt());
        record(receipt());
        assert!(scope.finish().is_err());
        assert!(!is_armed());
    }

    #[test]
    fn resolver_capture_clears_on_panic_and_does_not_cross_threads() {
        let result = std::panic::catch_unwind(|| {
            let _scope = TraceGuard::begin().unwrap();
            record(receipt());
            std::thread::spawn(|| {
                assert!(!is_armed());
                record(receipt());
            })
            .join()
            .unwrap();
            panic!("deliberate scoped diagnostic panic");
        });
        assert!(result.is_err());
        assert!(!is_armed());
        let scope = TraceGuard::begin().unwrap();
        record(receipt());
        assert_eq!(scope.finish().unwrap().generation, 7);
    }

    #[test]
    fn public_search_receipt_records_override_and_registered_policy_separately() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let config = serde_json::from_value(json!({
            "name":"receipt", "vector_dim":2, "metric":"cosine", "recall_sla":0.95
        }))
        .unwrap();
        db.create_collection(config).unwrap();
        db.upsert(
            "receipt",
            vec![
                serde_json::from_value(json!({"id":"a", "vector":[1.0,0.0]})).unwrap(),
                serde_json::from_value(json!({"id":"b", "vector":[0.0,1.0]})).unwrap(),
            ],
        )
        .unwrap();
        let request = || {
            serde_json::from_value::<SearchRequest>(json!({
                "vector":[0.8,0.2], "k":1, "with_payload":false
            }))
            .unwrap()
        };
        let mut bad = request();
        bad.vector[0] = f32::NAN;
        assert!(db.benchmark_search_with_policy("receipt", bad).is_err());
        assert!(!is_armed());
        let before = db
            .benchmark_search_with_policy("receipt", request())
            .unwrap();
        assert_eq!(before.response.hits[0].id, "a");
        assert_eq!(before.policy.target_source, "collection_sla");
        assert_eq!(
            before.policy.resolved_ef,
            crate::h2qg::ef_search_for_recall_target(1, crate::h2qg::DEFAULT_RECALL_TARGET, 2, 2)
        );
        assert_eq!(before.policy.ef_source, "static_heuristic");
        assert_eq!(
            before.policy.calibration_reason,
            Some("no_held_out_queries")
        );
        db.calibrate_collection_with_queries("receipt", 1, &[vec![0.1, 0.9]], &[vec![0.9, 0.1]])
            .unwrap();
        let measured = db
            .benchmark_search_with_policy("receipt", request())
            .unwrap();
        assert_eq!(measured.policy.generation, before.policy.generation);
        assert_eq!(measured.policy.ef_source, "held_out_validated");
        assert_eq!(measured.policy.resolved_ef, 1);
        assert_eq!(measured.policy.validated_ef, Some(1));
        assert!(measured.policy.calibration_eligible);
        assert_eq!(measured.policy.calibration_reason, None);
        let mut explicit = request();
        explicit.ef_search = Some(3);
        let explicit = db
            .benchmark_search_with_policy("receipt", explicit)
            .unwrap();
        assert_eq!(explicit.policy.ef_source, "request");
        assert_eq!(explicit.policy.resolved_ef, 3);
        assert_eq!(explicit.policy.validated_ef, Some(1));
        assert!(explicit.policy.calibration_eligible);
        let mut overridden = request();
        overridden.recall_target = Some(0.97);
        let overridden = db
            .benchmark_search_with_policy("receipt", overridden)
            .unwrap();
        assert_eq!(overridden.policy.target_source, "request");
        assert_eq!(overridden.policy.resolved_target, 0.97);
        assert_eq!(overridden.policy.resolved_ef, 128);
        assert_eq!(
            overridden.policy.calibration_reason,
            Some("target_mismatch")
        );
        assert!(!overridden.policy.calibration_eligible);
        db.configure_recall_monitor_interval_secs(0);
        let disabled = db
            .benchmark_search_with_policy("receipt", request())
            .unwrap();
        assert_eq!(disabled.policy.ef_source, "static_heuristic");
        assert_eq!(
            disabled.policy.calibration_reason,
            Some("monitoring_disabled")
        );
        assert!(!disabled.policy.calibration_eligible);
        db.configure_recall_monitor_interval_secs(1800);
        db.upsert(
            "receipt",
            vec![serde_json::from_value(json!({"id":"c", "vector":[0.5,0.5]})).unwrap()],
        )
        .unwrap();
        let stale = db
            .benchmark_search_with_policy("receipt", request())
            .unwrap();
        assert!(stale.policy.generation > measured.policy.generation);
        assert_eq!(stale.policy.calibration_reason, Some("stale_generation"));
        assert!(!stale.policy.calibration_eligible);
        assert!(db.benchmark_capture_mutable_h2qg("receipt").is_err());
        assert!(!is_armed());
    }
}
