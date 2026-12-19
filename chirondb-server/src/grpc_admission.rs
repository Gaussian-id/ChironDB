//! Async admission for authenticated canonical Search requests. The trusted
//! route creates this holder; metadata cannot request borrowing or skip work
//! admission. Global, queue and deadline bounds are retained.
use crate::{
    Db,
    auth::{AuthConfig, WorkPermit},
    rbac::Permission,
};
use std::sync::{Arc, Mutex};
use tonic::Status;

#[derive(Clone, Default)]
pub(crate) struct SearchAdmission(Arc<Mutex<Option<Pending>>>);

struct Pending {
    auth: AuthConfig,
    db: Db,
    principal: Permission,
    request_id: Option<String>,
}

impl SearchAdmission {
    pub(crate) fn register(
        &self,
        auth: AuthConfig,
        db: Db,
        principal: Permission,
        request_id: Option<String>,
    ) -> Result<(), Status> {
        let mut pending = self
            .0
            .lock()
            .map_err(|_| Status::unavailable("work admission unavailable"))?;
        if pending.is_some() {
            return Err(Status::unavailable("work admission is already registered"));
        }
        *pending = Some(Pending {
            auth,
            db,
            principal,
            request_id,
        });
        Ok(())
    }

    pub(crate) async fn acquire(&self) -> Result<Option<Arc<WorkPermit>>, Status> {
        let pending = self
            .0
            .lock()
            .map_err(|_| Status::unavailable("work admission unavailable"))?
            .take();
        let Some(pending) = pending else {
            // Authentication/rate-limit failures have no admission request.
            return Ok(None);
        };
        if let Some(permit) = pending.auth.begin_search_work(&pending.principal).await {
            return Ok(Some(Arc::new(permit)));
        }
        metrics::counter!("gaussdb_work_limited_requests_total", "transport" => "grpc")
            .increment(1);
        crate::dispatch::dispatch_shed_audit(&pending.db, || {
            pending.db.audit_access_event(
                "resource",
                "grpc_work_limit",
                "denied",
                None,
                &pending.principal.id,
                pending.principal.tenant_id.as_deref(),
                "grpc",
                pending.request_id.as_deref(),
                Some("resource_exhausted"),
            )
        })
        .map_err(|_| Status::unavailable("audit unavailable"))?;
        tokio::time::sleep(crate::dispatch::SHED_RESPONSE_DELAY).await;
        Err(Status::resource_exhausted("server overloaded"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::GrpcAuthInterceptor, grpc_protected::GuardedService};
    use axum::{body::Bytes, http};
    use http_body::{Body, Frame};
    use std::{
        convert::Infallible,
        future::Future,
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tonic::{codegen::Service, server::NamedService, service::interceptor::InterceptedService};

    #[derive(Clone)]
    struct Reply(Db);
    impl NamedService for Reply {
        const NAME: &'static str = "chirondb.v1.ChironDb";
    }
    impl Service<http::Request<tonic::body::Body>> for Reply {
        type Response = http::Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
            let db = self.0.clone();
            let permission = request.extensions().get::<Permission>().unwrap().clone();
            Box::pin(async move {
                db.audit_access_event(
                    "access",
                    "grpc_request",
                    "authorized",
                    None,
                    &permission.id,
                    permission.tenant_id.as_deref(),
                    "grpc",
                    None,
                    None,
                )
                .unwrap();
                Ok(http::Response::new(tonic::body::Body::new(ReplyBody(
                    Some(Bytes::from_static(b"ok")),
                ))))
            })
        }
    }
    struct ReplyBody(Option<Bytes>);
    impl Body for ReplyBody {
        type Data = Bytes;
        type Error = Status;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
            Poll::Ready(self.get_mut().0.take().map(|bytes| Ok(Frame::data(bytes))))
        }
    }
    fn service(
        db: &Db,
        auth: &AuthConfig,
    ) -> GuardedService<InterceptedService<Reply, GrpcAuthInterceptor>> {
        GuardedService::new(
            InterceptedService::new(
                Reply(db.clone()),
                GrpcAuthInterceptor::new(auth.clone(), db.clone()),
            ),
            false,
        )
    }
    fn request() -> http::Request<tonic::body::Body> {
        http::Request::builder()
            .uri("/chirondb.v1.ChironDb/Search")
            .body(tonic::body::Body::empty())
            .unwrap()
    }
    fn records(directory: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(directory.join("audit/audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn permit_survives_handler_and_is_released_when_body_finishes() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let auth = AuthConfig::disabled().with_work_limits(1, 1);
        let principal = auth.permission_for(None).unwrap();
        let mut service = service(&db, &auth);
        let mut response = service.call(request()).await.unwrap();
        assert!(auth.try_begin_work(&principal).is_none());
        assert!(
            std::future::poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx))
                .await
                .unwrap()
                .is_ok()
        );
        assert!(auth.try_begin_work(&principal).is_none());
        assert!(
            std::future::poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx))
                .await
                .is_none()
        );
        assert!(auth.try_begin_work(&principal).is_some());
        assert_eq!(records(directory.path()).len(), 2);
        crate::audit::verify_hash_chain(directory.path()).unwrap();
    }

    #[tokio::test]
    async fn queued_search_waits_for_a_permit_instead_of_rejecting() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let auth = AuthConfig::disabled().with_work_limits(1, 1);
        let mut service = service(&db, &auth);
        let first = service.call(request()).await.unwrap();
        let mut pending = service.call(request());
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(pending.as_mut().poll(cx).is_pending())).await
        );
        drop(first);
        let response = tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .unwrap()
            .unwrap();
        assert!(!response.headers().contains_key("grpc-status"));
        drop(response);
        assert_eq!(records(directory.path()).len(), 4);
        crate::audit::verify_hash_chain(directory.path()).unwrap();
    }

    #[tokio::test]
    async fn canceled_waiter_completes_auth_audit_and_releases_queue_position() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let auth = AuthConfig::disabled().with_work_limits(1, 1);
        let principal = auth.permission_for(None).unwrap();
        let mut service = service(&db, &auth);
        let first = service.call(request()).await.unwrap();
        let mut pending = service.call(request());
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(pending.as_mut().poll(cx).is_pending())).await
        );
        drop(pending);
        drop(first);
        assert!(auth.try_begin_work(&principal).is_some());
        let records = records(directory.path());
        assert_eq!(
            records
                .iter()
                .filter(|r| r["operation"] == "grpc_authenticate")
                .count(),
            2
        );
        assert_eq!(
            records
                .iter()
                .filter(|r| r["operation"] == "grpc_request")
                .count(),
            1
        );
        crate::audit::verify_hash_chain(directory.path()).unwrap();
    }

    #[tokio::test]
    async fn full_queue_remains_explicitly_rejected_and_audited() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let auth = AuthConfig::disabled().with_work_limits(1, 1);
        let principal = auth.permission_for(None).unwrap();
        let mut service = service(&db, &auth);
        let first = service.call(request()).await.unwrap();
        let mut waiting = Vec::new();
        for _ in 0..8 {
            let mut future = service.call(request());
            assert!(
                std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx).is_pending())).await
            );
            waiting.push(future);
        }
        let response = service.call(request()).await.unwrap();
        assert_eq!(response.headers()["grpc-status"], "8");
        let records = records(directory.path());
        assert_eq!(
            records
                .iter()
                .filter(|r| r["operation"] == "grpc_authenticate")
                .count(),
            10
        );
        assert_eq!(
            records
                .iter()
                .filter(|r| r["operation"] == "grpc_work_limit" && r["outcome"] == "denied")
                .count(),
            1
        );
        drop((waiting, first, response));
        assert!(auth.try_begin_work(&principal).is_some());
        crate::audit::verify_hash_chain(directory.path()).unwrap();
    }
}
