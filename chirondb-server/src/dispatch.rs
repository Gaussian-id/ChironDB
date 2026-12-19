//! Phase 2A — direct-call dispatch for the search hot path.
//!
//! # Why this exists
//!
//! Every `/search` and `/search_batch` request previously ran inside
//! `tokio::task::spawn_blocking`. At c=80, that queues 80 tasks for a
//! small blocking pool; the submit/join overhead is 20–50 µs per
//! request — 2–5% of wall time at low concurrency, worse at high
//! concurrency (2026-06-16 AM bench: the dispatch path was the
//! ceiling at 110–117 QPS across three structurally different
//! backends — HNSW+SQ8, HNSW+full-f32, RaBitQ+SQ8).
//!
//! `Db::search` and `Db::multi_search` are synchronous, in-memory
//! operations on the HNSW / RaBitQ graph. They do no async I/O, never
//! block on a future, never hold a non-`Send` guard, and finish in
//! microseconds to a few milliseconds. Calling them directly on the
//! axum task is therefore safe — and removes a measurable slice of
//! per-request wall time at high concurrency.
//!
//! # Contract
//!
//! [`dispatch_search`] and [`dispatch_multi_search`] accept a closure
//! shaped like `move || db.search(&collection, request)` and invoke it
//! synchronously on the calling tokio task. The closure MUST:
//!
//! * Not block on async I/O (no `.await` on a real future).
//! * Not hold a non-`Send` guard across the call.
//! * Finish in milliseconds (typical: <5 ms; allowed up to 50 ms
//!   under load on a single process).
//!
//! The API layer maps the returned `GaussError` into `ApiError` at
//! the handler boundary.
//!
//! # Long searches and the runtime
//!
//! A search can take tens of milliseconds of CPU. Run inline on a worker
//! of a multi-thread runtime, it also holds every task queued on that
//! worker, including finished responses whose bodies release their work
//! permits; with as many permits as workers, searches then wait for
//! permits that only a free worker can release (m14, compute-1: C8 below
//! C4). The call therefore runs in `block_in_place`: still synchronous and
//! without a spawn, but the worker first hands its queued tasks to another
//! thread. A current-thread runtime, as in tests, runs it inline.
//!
//! # If the contract breaks
//!
//! If a future change introduces async I/O on the search path (e.g.
//! cold-tier fetch, remote sparse-index lookup), the right move is
//! to switch this module to a dedicated `rayon` pool with a bounded
//! queue — the handler call sites stay identical. The two functions
//! below are the single point of change.

use crate::Result as GaussResult;
use crate::model::{MultiSearchResponse, SearchResponse};

/// Run a synchronous search on the calling tokio task.
///
/// The closure is invoked inline. It MUST satisfy the contract in the
/// module docs. On error, returns the underlying `GaussError`; the
/// API layer converts it to `ApiError` at the handler boundary.
#[inline]
pub fn dispatch_search<F>(f: F) -> GaussResult<SearchResponse>
where
    F: FnOnce() -> GaussResult<SearchResponse>,
{
    leave_runtime(f)
}

/// Run a synchronous multi-search on the calling tokio task. Same
/// contract as [`dispatch_search`].
#[inline]
pub fn dispatch_multi_search<F>(f: F) -> GaussResult<MultiSearchResponse>
where
    F: FnOnce() -> GaussResult<MultiSearchResponse>,
{
    leave_runtime(f)
}

/// Run synchronous SQL engine work from a PostgreSQL wire handler. Same
/// contract and reason as [`dispatch_search`]: a statement can take
/// milliseconds of CPU, and run inline it would hold every task queued on its
/// worker (m15, compute-1: an indexed-limit load used 2.4 of 4 CPUs).
#[inline]
pub(crate) fn dispatch_sql<T>(f: impl FnOnce() -> T) -> T {
    leave_runtime(f)
}

/// How long a load-shed rejection (429, `RESOURCE_EXHAUSTED`, SQLSTATE 53300)
/// waits on an async timer before it is sent. The request holds no work slot
/// or queue position meanwhile; clients that retry at once then spend less
/// CPU on rejections that admitted searches need. Delayed rejections in
/// flight are at most the shed rate times the delay: one per retrying
/// connection (or gRPC stream) for closed-loop clients, and for an open-loop
/// flood still a few KB each (100k/s is 1,000 timers at 10 ms).
// 10 ms: the smallest of 10/25/50 ms that kept C64 good QPS >= 0.9x C8 (0.93x)
// in the glove-100 retry-storm test on a 4-CPU container.
pub(crate) const SHED_RESPONSE_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

/// Append a load-shed audit record. Grouped acknowledgement does not wait for
/// its fsync; a durable profile does, and that wait must not park a runtime
/// worker that admitted requests need to finish and release their permits.
pub(crate) fn dispatch_shed_audit<T>(db: &crate::Db, f: impl FnOnce() -> T) -> T {
    if db.audit_read_ack() == crate::audit::ReadAck::Durable {
        leave_runtime(f)
    } else {
        f()
    }
}

/// See "Long searches and the runtime" in the module docs.
fn leave_runtime<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GaussError;
    use crate::model::SearchHit;
    use serde_json::json;

    #[test]
    fn dispatch_search_runs_inline_and_propagates_ok() {
        let result = dispatch_search(|| {
            Ok(SearchResponse {
                hits: vec![SearchHit {
                    id: "id-1".to_string(),
                    score: 0.5,
                    payload: json!({ "tag": "unit" }),
                }],
                degraded: false,
                searched: 1,
                elapsed_ms: 0,
                graph: None,
            })
        });
        let response = result.expect("dispatch should propagate Ok");
        assert_eq!(response.hits.len(), 1);
        assert_eq!(response.hits[0].id, "id-1");
        assert!((response.hits[0].score - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn search_leaves_its_runtime_worker_free_for_other_tasks() {
        // One worker: a finished response's body (here, the sender) is queued
        // on the worker that runs the search, and must still make progress.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            tokio::spawn(async {
                let (sender, receiver) = std::sync::mpsc::channel();
                tokio::spawn(async move { sender.send(()).unwrap() });
                dispatch_search(|| {
                    receiver
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .map_err(|_| GaussError::ResourceExhausted("queued task starved".into()))?;
                    Ok(SearchResponse {
                        hits: Vec::new(),
                        degraded: false,
                        searched: 0,
                        elapsed_ms: 0,
                        graph: None,
                    })
                })
            })
            .await
            .unwrap()
        });
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn sql_leaves_its_runtime_worker_free_for_other_tasks() {
        // One worker: a task queued on the worker that runs the statement
        // (another connection's response, say) must still make progress.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            tokio::spawn(async {
                let (sender, receiver) = std::sync::mpsc::channel();
                tokio::spawn(async move { sender.send(()).unwrap() });
                dispatch_sql(|| receiver.recv_timeout(std::time::Duration::from_secs(5)))
            })
            .await
            .unwrap()
        });
        assert!(result.is_ok(), "queued task starved: {result:?}");
    }

    #[test]
    fn dispatch_search_propagates_err() {
        let result = dispatch_search(|| Err(GaussError::CollectionNotFound("missing".to_string())));
        assert!(matches!(result, Err(GaussError::CollectionNotFound(_))));
    }

    #[test]
    fn dispatch_multi_search_runs_inline() {
        let result = dispatch_multi_search(|| {
            Ok(MultiSearchResponse {
                results: Vec::new(),
                fused: None,
            })
        });
        let response = result.expect("multi dispatch should propagate Ok");
        assert!(response.results.is_empty());
        assert!(response.fused.is_none());
    }
}
