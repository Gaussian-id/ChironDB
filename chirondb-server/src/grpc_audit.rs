//! Join successful legacy Search authentication with its authorization audit.
//! The server route creates the holder; clients cannot opt out of durability.
use crate::{Db, audit::AuditReceipt};
use std::sync::{Arc, Mutex};
use tonic::Status;

#[derive(Clone, Default)]
pub(crate) struct SearchAudit(Arc<Mutex<[Option<AuditReceipt>; 2]>>);

impl SearchAudit {
    pub(crate) fn authenticate(
        &self,
        db: &Db,
        context: &crate::audit::AuditContext,
    ) -> Result<(), Status> {
        let receipt = db
            .audit_authentication_deferred("grpc_authenticate", context)
            .map_err(|_| Status::unavailable("audit unavailable"))?;
        let mut pending = self
            .0
            .lock()
            .map_err(|_| Status::unavailable("audit unavailable"))?;
        if pending[0].is_some() {
            return Err(Status::unavailable(
                "authentication audit is already pending",
            ));
        }
        pending[0] = Some(receipt);
        Ok(())
    }

    /// Only the trusted canonical read route reaches this after RBAC passed.
    /// Both records remain owned until the response publication boundary.
    pub(crate) fn authorize(
        &self,
        db: &Db,
        collection: &str,
        context: &crate::audit::AuditContext,
    ) -> Result<(), Status> {
        let mut pending = self
            .0
            .lock()
            .map_err(|_| Status::unavailable("audit unavailable"))?;
        if pending[0].is_none() || pending[1].is_some() {
            return Err(Status::unavailable("search audit state is invalid"));
        }
        let receipt = db
            .audit_authorized_read_deferred("grpc_request", collection, context)
            .map_err(|_| Status::unavailable("audit unavailable"))?;
        receipt.request_durability();
        pending[1] = Some(receipt);
        Ok(())
    }

    /// Also called for decoder, permission, admission and handler errors.
    /// A failed durable acknowledgement must replace any successful response.
    pub(crate) fn finish(&self) -> Result<(), Status> {
        let receipts = std::mem::take(
            &mut *self
                .0
                .lock()
                .map_err(|_| Status::unavailable("audit unavailable"))?,
        );
        // Both records describe a read that passed authentication; denials
        // took the synchronous durable path. The operator's ReadAck decides
        // whether publication waits for their fsync (default: it does).
        for receipt in receipts.into_iter().flatten() {
            receipt
                .acknowledge_read()
                .map_err(|_| Status::unavailable("audit unavailable"))?;
        }
        Ok(())
    }

    /// [`Self::finish`] on the blocking pool. A durable acknowledgement
    /// waits on the audit group-commit condvar for an fsync (tens of ms on
    /// a slow disk); waiting on a Tokio worker would stall every other
    /// request scheduled on it, so with few workers a handful of pending
    /// fsyncs idled the whole engine. Publication still waits for the
    /// result, and a failed or panicked wait stays fail-closed.
    pub(crate) async fn finish_off_runtime(self) -> Result<(), Status> {
        tokio::task::spawn_blocking(move || self.finish())
            .await
            .unwrap_or_else(|_| Err(Status::unavailable("audit unavailable")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{AuthConfig, GrpcAuthInterceptor},
        grpc_protected::GuardedService,
    };
    use axum::http;
    use std::{
        convert::Infallible,
        future::{Ready, ready},
        task::{Context, Poll},
    };
    use tonic::{Request, codegen::Service, server::NamedService, service::Interceptor};

    #[derive(Clone)]
    struct DecoderError {
        db: Db,
        auth: AuthConfig,
    }
    impl NamedService for DecoderError {
        const NAME: &'static str = "chirondb.v1.ChironDb";
    }
    impl Service<http::Request<tonic::body::Body>> for DecoderError {
        type Response = http::Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = Ready<Result<Self::Response, Self::Error>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
            let (parts, _) = request.into_parts();
            let mut request = Request::new(());
            *request.extensions_mut() = parts.extensions;
            let status =
                match GrpcAuthInterceptor::new(self.auth.clone(), self.db.clone()).call(request) {
                    Ok(_) => Status::invalid_argument("synthetic decoder error"),
                    Err(status) => status,
                };
            ready(Ok(status.into_http()))
        }
    }

    #[tokio::test]
    async fn decoder_and_rate_limit_errors_complete_authentication_audit() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let mut service = GuardedService::new(
            DecoderError {
                db: db.clone(),
                auth: AuthConfig::disabled().with_rate_limit(Some(1)),
            },
            false,
        );
        for expected in ["3", "8"] {
            let request = http::Request::builder()
                .uri("/chirondb.v1.ChironDb/Search")
                .body(tonic::body::Body::empty())
                .unwrap();
            let response = service.call(request).await.unwrap();
            assert_eq!(response.headers().get("grpc-status").unwrap(), expected);
        }
        let rows = std::fs::read_to_string(directory.path().join("audit/audit.jsonl")).unwrap();
        let rows = rows
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        // The rate-limited call is audited by its denial record alone.
        assert_eq!(
            rows.iter()
                .filter(|r| r["operation"] == "grpc_authenticate")
                .count(),
            1
        );
        assert_eq!(
            rows.iter()
                .filter(|r| r["operation"] == "grpc_rate_limit")
                .count(),
            1
        );
        crate::audit::verify_hash_chain(directory.path()).unwrap();
    }
}
