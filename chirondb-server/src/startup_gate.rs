//! HTTP answers while the database is still opening.
//!
//! The server binds its HTTP listener before recovery and serves
//! [`StartupGate::router`] on it. Until [`StartupGate::open`] installs the
//! real router, `/health` and `/v1/health` answer 503 `starting` with the
//! current phase and every other path answers a coded 503. Nothing reaches the
//! database or authentication before then. After `open`, the same listener
//! hands every request to the real router.

use std::{
    convert::Infallible,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::Request,
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tonic::codegen::Service;

/// Seconds a client should wait before it retries a request during startup.
const RETRY_AFTER_SECONDS: &str = "1";

#[derive(Clone)]
pub struct StartupGate(Arc<GateState>);

struct GateState {
    started: Instant,
    phase: Mutex<&'static str>,
    router: OnceLock<Router>,
}

impl Default for StartupGate {
    fn default() -> Self {
        Self::new()
    }
}

impl StartupGate {
    pub fn new() -> Self {
        Self(Arc::new(GateState {
            started: Instant::now(),
            phase: Mutex::new("init"),
            router: OnceLock::new(),
        }))
    }

    /// The phase `/health` reports until [`Self::open`].
    pub fn set_phase(&self, phase: &'static str) {
        *self.0.phase.lock().unwrap_or_else(|p| p.into_inner()) = phase;
    }

    fn phase(&self) -> &'static str {
        *self.0.phase.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Time since the gate was created, i.e. since startup began.
    pub fn elapsed(&self) -> Duration {
        self.0.started.elapsed()
    }

    /// Serve `router` for every later request. Only the first call counts.
    pub fn open(&self, router: Router) {
        let _ = self.0.router.set(router);
    }

    /// The service to serve on the early listener. `tls` adds HSTS to the
    /// starting answers, as the TLS router does for its own.
    pub fn router(&self, tls: bool) -> Router {
        let gate = self.clone();
        let router = Router::new()
            .fallback(move |request: Request| {
                let gate = gate.clone();
                async move { gate.dispatch(request).await }
            })
            .layer(middleware::map_response(crate::api::security_headers));
        if tls {
            router.layer(middleware::map_response(
                crate::api::strict_transport_security,
            ))
        } else {
            router
        }
    }

    async fn dispatch(&self, request: Request) -> Response {
        let Some(router) = self.0.router.get() else {
            return self.starting(request.uri().path());
        };
        // An axum `Router` is always ready, so `call` needs no `poll_ready`.
        let result: Result<Response, Infallible> = router.clone().call(request).await;
        match result {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }

    fn starting(&self, path: &str) -> Response {
        let body = if matches!(path, "/health" | "/v1/health") {
            json!({
                "status": "starting",
                "phase": self.phase(),
                "elapsed_ms": self.elapsed().as_millis() as u64,
            })
        } else {
            let detail = chirondb_core::error::ErrorDetail::SERVER_STARTING;
            json!({
                "error": "server is starting",
                "code": detail.code,
                "retryable": detail.retryable,
            })
        };
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, RETRY_AFTER_SECONDS)],
            Json(body),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, routing::get};

    async fn send(router: &Router, path: &str) -> (StatusCode, Option<String>, serde_json::Value) {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = router.clone().call(request).await.unwrap();
        let status = response.status();
        let retry = response
            .headers()
            .get(header::RETRY_AFTER)
            .map(|value| value.to_str().unwrap().to_string());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, retry, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn answers_starting_until_open_then_serves_the_real_router() {
        let gate = StartupGate::new();
        let served = gate.router(false);
        gate.set_phase("collections");
        for path in ["/health", "/v1/health"] {
            let (status, retry, body) = send(&served, path).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(retry.as_deref(), Some("1"));
            assert_eq!(body["status"], "starting");
            assert_eq!(body["phase"], "collections");
            assert!(body["elapsed_ms"].is_u64());
        }
        let (status, retry, body) = send(&served, "/v1/collections").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(retry.as_deref(), Some("1"));
        assert_eq!(body["code"], "server.starting");

        gate.open(Router::new().route("/health", get(|| async { Json(json!({"status":"ok"})) })));
        let (status, retry, body) = send(&served, "/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(retry, None);
        assert_eq!(body["status"], "ok");
    }
}
