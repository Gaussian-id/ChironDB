//! `x-request-id` for every HTTP and gRPC request.
//!
//! A client id is kept when it is 1 to 128 visible ASCII characters;
//! anything else (missing, empty, too long, spaces, non-ASCII) is replaced by
//! a UUID v4. The id is written back into the request headers, where the
//! audit log already reads it, wraps the whole request in an INFO `request`
//! span so every log line carries it, and is returned on every response,
//! including errors produced by inner layers.
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use axum::http::{HeaderName, HeaderValue, Request, Response};
use tonic::codegen::Service;
use tracing::Instrument;

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const MAX_CLIENT_ID_BYTES: usize = 128;

fn accepted(value: &HeaderValue) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_CLIENT_ID_BYTES
        && bytes.iter().all(u8::is_ascii_graphic)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RequestIdLayer;

impl<S> tower_layer::Layer<S> for RequestIdLayer {
    type Service = RequestId<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequestId(inner)
    }
}

#[derive(Clone, Debug)]
pub struct RequestId<S>(S);

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for RequestId<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    S::Future: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<ReqBody>) -> Self::Future {
        let id = match request.headers().get(&X_REQUEST_ID) {
            Some(value) if accepted(value) => value.clone(),
            _ => HeaderValue::try_from(uuid::Uuid::new_v4().to_string())
                .expect("a UUID is a valid header value"),
        };
        request.headers_mut().insert(X_REQUEST_ID, id.clone());
        let span = tracing::info_span!(
            "request",
            request_id = id.to_str().expect("checked visible ASCII")
        );
        let response = span.in_scope(|| self.0.call(request));
        Box::pin(
            async move {
                let mut response = response.await?;
                response.headers_mut().insert(X_REQUEST_ID, id);
                Ok(response)
            }
            .instrument(span),
        )
    }
}
