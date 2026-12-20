use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Extension, Path, Query, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{delete, get, post, put},
};
use axum_server::tls_rustls::RustlsConfig;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_executor::block_on;
use serde_json::json;
use tokio::{net::TcpListener, sync::mpsc};
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tokio_util::sync::CancellationToken;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};

use std::collections::HashSet;

use chirondb_types::chironql::{ChironQlError, ChironQlRequest};
use chirondb_types::graph::{
    ConfigureEdgeTypeRequest, EdgePropertyMode, EdgeToken, GraphCapability, GraphDeferredSessionId,
    GraphTraversalQueryRequest, RelateBatchRequest, RelateRequest, UpdateEdgeRequest,
};

use crate::{
    Db, GaussError,
    auth::{AuthConfig, require_http_auth},
    chironql_exec::{self, ExecContext, Session},
    dispatch,
    events::{EventHub, ServerEvent},
    model::{
        CollectionConfig, CountRequest, DeleteByFilterRequest, DeletePoints, GetPointsRequest,
        HybridSearchRequest, MultiSearchRequest, PruneWalArchiveRequest, RecommendRequest,
        RerankRequest, RestoreRequest, ScrollRequest, SearchRequest, SetPayloadRequest,
        SnapshotRequest, StatusResponse, UpdatePayloadSchemaRequest, UpsertPoints,
    },
    observability,
    rbac::{Permission, authorize_graph},
    security_paths::StoragePolicy,
    segment::ColdObjectStoreConfig,
};

#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub mcp: Option<crate::mcp::McpServer>,
    pub cors_origins: Vec<String>,
    pub ws_metrics_interval: Duration,
    pub events: EventHub,
    pub storage_policy: StoragePolicy,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            mcp: None,
            cors_origins: Vec::new(),
            ws_metrics_interval: Duration::from_millis(5000),
            events: EventHub::default(),
            storage_policy: StoragePolicy::default(),
        }
    }
}

#[derive(Clone)]
struct AppState {
    db: Db,
    events: EventHub,
    ws_metrics_interval: Duration,
    storage_policy: StoragePolicy,
}

pub fn router(db: Db) -> Router {
    router_with_options(db, AuthConfig::disabled(), ServerOptions::default())
}

pub fn router_with_auth(db: Db, auth: AuthConfig) -> Router {
    router_with_options(db, auth, ServerOptions::default())
}

fn protected_routes() -> Router<AppState> {
    Router::new()
        .route("/metrics", get(metrics))
        .route("/sql", post(sql_execute))
        .route("/sql/transactions", post(sql_transaction_begin))
        .route(
            "/sql/transactions/{handle}/execute",
            post(sql_transaction_execute),
        )
        .route(
            "/sql/transactions/{handle}/commit",
            post(sql_transaction_commit),
        )
        .route(
            "/sql/transactions/{handle}",
            delete(sql_transaction_rollback),
        )
        .route("/transactions/{transaction_id}", get(transaction_status))
        .route(
            "/collections",
            get(list_collections).post(create_collection),
        )
        .route("/collections/{collection}", delete(delete_collection))
        .route(
            "/collections/{collection}/payload_schema",
            put(update_payload_schema),
        )
        .route("/collections/{collection}/points", put(upsert_points))
        .route("/collections/{collection}/points/get", post(get_points))
        .route(
            "/collections/{collection}/points/payload",
            post(set_payload),
        )
        .route(
            "/collections/{collection}/points/delete",
            post(delete_points),
        )
        .route(
            "/collections/{collection}/points/delete/filter",
            post(delete_by_filter),
        )
        .route("/ml/jobs/{id}", get(ml_job))
        .route("/ml/views/{name}", get(ml_view).delete(ml_drop_view))
        .route(
            "/ml/views/{name}/refresh-policy",
            put(ml_set_refresh_policy),
        )
        .route("/ml/views/{name}/refresh-status", get(ml_refresh_status))
        .route("/chironql", post(chironql_execute))
        .route("/chironql/parse", post(chironql_parse))
        .route(
            "/collections/{collection}/graph",
            put(enable_graph).delete(drop_graph),
        )
        .route(
            "/collections/{collection}/graph/types",
            get(list_graph_types),
        )
        .route(
            "/collections/{collection}/graph/types/{edge_type}",
            put(configure_graph_type),
        )
        .route(
            "/collections/{collection}/graph/traverse",
            post(traverse_graph),
        )
        .route(
            "/collections/{collection}/graph/deferred-sessions",
            post(open_graph_deferred_session),
        )
        .route(
            "/collections/{collection}/graph/deferred-sessions/{session_id}/points",
            post(upsert_graph_deferred_points),
        )
        .route(
            "/collections/{collection}/graph/deferred-sessions/{session_id}/edges",
            post(relate_graph_deferred),
        )
        .route(
            "/collections/{collection}/graph/deferred-sessions/{session_id}/commit",
            post(commit_graph_deferred_session),
        )
        .route(
            "/collections/{collection}/graph/deferred-sessions/{session_id}/abort",
            post(abort_graph_deferred_session),
        )
        .route("/collections/{collection}/edges", post(relate_graph))
        .route(
            "/collections/{collection}/edges/batch",
            post(relate_graph_batch),
        )
        .route(
            "/collections/{collection}/edges/{edge_id}",
            delete(unrelate_graph)
                .patch(merge_graph_edge_properties)
                .put(replace_graph_edge_properties),
        )
        .route("/collections/{collection}/search", post(search))
        .route("/collections/{collection}/search/batch", post(search_batch))
        .route(
            "/collections/{collection}/search/stream",
            post(search_stream),
        )
        .route(
            "/collections/{collection}/hybrid_search",
            post(hybrid_search),
        )
        .route(
            "/collections/{collection}/text_hybrid_search",
            post(text_hybrid_search),
        )
        .route("/collections/{collection}/multi_search", post(multi_search))
        .route("/collections/{collection}/recommend", post(recommend))
        .route("/collections/{collection}/rerank", post(rerank))
        .route("/collections/{collection}/count", post(count))
        .route("/collections/{collection}/index_status", get(index_status))
        .route("/collections/{collection}/scroll", post(scroll))
        .route("/collections/{collection}/compact", post(compact))
        .route("/collections/{collection}/calibrate", post(calibrate))
        .route(
            "/collections/{collection}/compact/stream",
            post(compact_stream),
        )
        .route("/collections/{collection}/cold/tier", post(tier_cold))
        .route(
            "/collections/{collection}/wal_archive/prune",
            post(prune_wal_archive),
        )
        .route("/admin/snapshot", post(snapshot))
        .route("/admin/snapshot/stream", post(snapshot_stream))
        .route("/admin/restore", post(restore))
        .route("/admin/restore/stream", post(restore_stream))
        .route("/admin/shard_move", post(shard_move))
        .route("/ws/events", get(ws_events))
        .route("/ws/metrics", get(ws_metrics))
}

pub fn router_with_options(db: Db, auth: AuthConfig, options: ServerOptions) -> Router {
    let shutdown_db = db.clone();
    if db.identity_authority().is_some() {
        return crate::security_http::router(db, options)
            .layer(middleware::from_fn_with_state(
                shutdown_db,
                shutdown_admission,
            ))
            .layer(middleware::map_response(security_headers))
            .layer(crate::request_id::RequestIdLayer);
    }
    if let Err(error) = crate::ml_runtime::initialize(&db) {
        tracing::error!(error = %error, "ML scheduler recovery unavailable");
    }
    let _ = observability::init_metrics();
    let auth_db = db.clone();
    let state = AppState {
        db,
        events: options.events.clone(),
        ws_metrics_interval: options.ws_metrics_interval,
        storage_policy: options.storage_policy,
    };
    let public = Router::new()
        .route("/health", get(health))
        .route("/v1/health", get(health));
    let protected = protected_routes()
        .merge(Router::new().nest("/v1", protected_routes()))
        .route_layer(middleware::from_fn_with_state(
            (auth, auth_db),
            require_http_auth,
        ));

    let cors = build_cors(&options.cors_origins);

    let mut router = public
        .merge(protected)
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state);
    if let Some(mcp) = options.mcp {
        router = router.merge(mcp.router());
    }
    if let Some(cors) = cors {
        router = router.layer(cors);
    }
    router
        .layer(middleware::from_fn_with_state(
            shutdown_db,
            shutdown_admission,
        ))
        .layer(middleware::map_response(json_error_bodies))
        .layer(middleware::map_response(security_headers))
        .layer(crate::request_id::RequestIdLayer)
}

/// Error bodies that axum's extractors (or any other layer) write as plain
/// text become the JSON error shape, so every JSON-API error carries `code`.
/// The status and the message text are unchanged.
async fn json_error_bodies(response: Response) -> Response {
    let status = response.status();
    let plain_text = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/plain"));
    if !(status.is_client_error() || status.is_server_error()) || !plain_text {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024).await else {
        let reason = status.canonical_reason().unwrap_or("request failed");
        return (
            status,
            Json(json!({ "error": reason, "code": "internal.error" })),
        )
            .into_response();
    };
    let message = String::from_utf8_lossy(&bytes);
    let (code, retryable) = match status {
        StatusCode::UNAUTHORIZED => ("security.unauthenticated", false),
        StatusCode::FORBIDDEN => ("security.forbidden", false),
        StatusCode::NOT_FOUND => ("request.not_found", false),
        StatusCode::PAYLOAD_TOO_LARGE => ("request.too_large", false),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => ("request.unsupported_media_type", false),
        StatusCode::TOO_MANY_REQUESTS => ("request.rate_limited", true),
        StatusCode::SERVICE_UNAVAILABLE => ("server.unavailable", true),
        status if status.is_client_error() => ("request.invalid", false),
        _ => ("internal.error", false),
    };
    parts.headers.remove(axum::http::header::CONTENT_TYPE);
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    let body = Json(json!({ "error": message, "code": code, "retryable": retryable }));
    (parts, body).into_response()
}

/// Baseline response hardening for every HTTP response, including errors
/// produced by the auth and shutdown layers.
pub(crate) async fn security_headers(mut response: Response) -> Response {
    let overloaded = response.status() == StatusCode::TOO_MANY_REQUESTS;
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    // Every 429 tells clients when to retry, so they back off instead of
    // re-sending at once and keeping the server overloaded.
    if overloaded && !headers.contains_key(axum::http::header::RETRY_AFTER) {
        headers.insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from_static("1"),
        );
    }
    response
}

/// HSTS is only meaningful (and only safe to send) on a TLS listener.
pub(crate) async fn strict_transport_security(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    response
}

/// The HTTP router as served over TLS: [`router_with_options`] plus HSTS.
pub fn tls_router_with_options(db: Db, auth: AuthConfig, options: ServerOptions) -> Router {
    router_with_options(db, auth, options)
        .layer(middleware::map_response(strict_transport_security))
}

async fn shutdown_admission(
    State(db): State<Db>,
    request: Request,
    next: middleware::Next,
) -> Response {
    let path = request.uri().path();
    let operational_read = matches!(path, "/health" | "/v1/health" | "/metrics" | "/v1/metrics");
    if db.is_shutting_down() && !operational_read {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "server is shutting down",
                "code": "server.shutting_down",
                "retryable": true,
            })),
        )
            .into_response();
    }
    next.run(request).await
}

pub(crate) fn build_cors(origins: &[String]) -> Option<CorsLayer> {
    if origins.is_empty() {
        return None;
    }
    if origins.iter().any(|o| o == "*") {
        return Some(CorsLayer::permissive());
    }
    let parsed: Vec<HeaderValue> = origins.iter().filter_map(|o| o.parse().ok()).collect();
    if parsed.is_empty() {
        return None;
    }
    Some(
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(parsed))
            .allow_methods(tower_http::cors::Any)
            .allow_headers(tower_http::cors::Any),
    )
}

pub async fn serve(db: Db, addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_listener(db, listener).await
}

pub async fn serve_with_auth(db: Db, auth: AuthConfig, addr: SocketAddr) -> std::io::Result<()> {
    serve_with_options(db, auth, addr, ServerOptions::default()).await
}

pub async fn serve_with_options(
    db: Db,
    auth: AuthConfig,
    addr: SocketAddr,
    options: ServerOptions,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, router_with_options(db, auth, options)).await
}

pub async fn serve_with_options_until(
    db: Db,
    auth: AuthConfig,
    addr: SocketAddr,
    options: ServerOptions,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_router_until(listener, router_with_options(db, auth, options), shutdown).await
}

/// Serve `router` on an already-bound listener until `shutdown`. The server
/// uses this to answer from [`crate::startup_gate`] before the database opens.
pub async fn serve_router_until(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await
}

pub async fn serve_tls_with_auth(
    db: Db,
    auth: AuthConfig,
    addr: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    client_ca: Option<PathBuf>,
) -> std::io::Result<()> {
    serve_tls_with_options(
        db,
        auth,
        addr,
        cert,
        key,
        client_ca,
        ServerOptions::default(),
    )
    .await
}

pub async fn serve_tls_with_options(
    db: Db,
    auth: AuthConfig,
    addr: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    client_ca: Option<PathBuf>,
    options: ServerOptions,
) -> std::io::Result<()> {
    let config = RustlsConfig::from_config(Arc::new(
        crate::tls::server_config(cert, key, client_ca).await?,
    ));
    axum_server::bind_rustls(addr, config)
        .serve(tls_router_with_options(db, auth, options).into_make_service())
        .await
}

pub async fn serve_tls_config_with_options(
    db: Db,
    auth: AuthConfig,
    addr: SocketAddr,
    tls: crate::tls::ReloadingTlsConfig,
    options: ServerOptions,
) -> std::io::Result<()> {
    let config = RustlsConfig::from_config(tls.server_config());
    axum_server::bind_rustls(addr, config)
        .serve(tls_router_with_options(db, auth, options).into_make_service())
        .await
}

pub async fn serve_tls_config_with_options_until(
    db: Db,
    auth: AuthConfig,
    addr: SocketAddr,
    tls: crate::tls::ReloadingTlsConfig,
    options: ServerOptions,
    shutdown: CancellationToken,
    drain_timeout: Duration,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_tls_router_until(
        listener,
        tls,
        tls_router_with_options(db, auth, options),
        shutdown,
        drain_timeout,
    )
    .await
}

/// TLS form of [`serve_router_until`]: connections still open at `shutdown`
/// get `drain_timeout` to finish.
pub async fn serve_tls_router_until(
    listener: TcpListener,
    tls: crate::tls::ReloadingTlsConfig,
    router: Router,
    shutdown: CancellationToken,
    drain_timeout: Duration,
) -> std::io::Result<()> {
    let config = RustlsConfig::from_config(tls.server_config());
    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        shutdown.cancelled().await;
        shutdown_handle.graceful_shutdown(Some(drain_timeout));
    });
    axum_server::from_tcp_rustls(listener.into_std()?, config)?
        .handle(handle)
        .serve(router.into_make_service())
        .await
}

pub async fn serve_listener(db: Db, listener: TcpListener) -> std::io::Result<()> {
    axum::serve(listener, router(db)).await
}

pub async fn serve_listener_with_auth(
    db: Db,
    auth: AuthConfig,
    listener: TcpListener,
) -> std::io::Result<()> {
    axum::serve(listener, router_with_auth(db, auth)).await
}

async fn health(State(state): State<AppState>) -> Response {
    state.db.refresh_metrics();
    let ready = state.db.durability_ready();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
        "status": if ready { "ok" } else { "degraded" },
        "version": env!("CARGO_PKG_VERSION"),
        })),
    )
        .into_response()
}

async fn transaction_status(
    State(state): State<AppState>,
    Path(transaction_id): Path<String>,
) -> Result<Json<chirondb_core::TransactionStatus>, ApiError> {
    Ok(Json(state.db.transaction_status(&transaction_id)?))
}

fn sql_owned_response(response: crate::SqlResponse) -> Response {
    match crate::response_buffer::ResponseBuffer::json_native(&response, 8 * 1024 * 1024) {
        Ok(bytes) => (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            axum::body::Bytes::from_owner(bytes),
        )
            .into_response(),
        Err(error) => ApiError::from(error).into_response(),
    }
}

/// `?budget_ms=N` bounds one SQL request. The request is canceled (and
/// nothing is committed) when the budget expires or the client disconnects.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SqlBudgetQuery {
    budget_ms: Option<u64>,
}

async fn sql_execute(
    State(state): State<AppState>,
    Extension(permission): Extension<Permission>,
    Query(budget): Query<SqlBudgetQuery>,
    Json(request): Json<chirondb_core::SqlExecutionRequest>,
) -> Response {
    if let Err(error) = crate::sql_security::authorize_request(&state.db, &permission, &request) {
        return ApiError::from(error).into_response();
    }
    let audit_context = chirondb_core::audit::AuditContext {
        principal_id: actor_name(&permission),
        tenant_id: permission.tenant_id.clone(),
        transport: "http".to_string(),
        request_id: request.retry_id.clone(),
    };
    let db = state.db.clone();
    match crate::request_cancel::run_cancellable(
        crate::request_cancel::budget_from_millis(budget.budget_ms),
        move |cancelled| {
            db.execute_sql_with_audit_cancellable_owned(request, &audit_context, cancelled)
        },
    )
    .await
    {
        Ok(response) => sql_owned_response(response),
        Err(error) => ApiError::from(error).into_response(),
    }
}

async fn sql_transaction_begin(
    State(state): State<AppState>,
    Extension(permission): Extension<Permission>,
) -> Result<Json<chirondb_core::SqlTransactionHandleResponse>, ApiError> {
    crate::sql_security::authorize_legacy(&state.db, &permission, crate::rbac::Action::Read)?;
    let audit_context = chirondb_core::audit::AuditContext {
        principal_id: actor_name(&permission),
        tenant_id: permission.tenant_id.clone(),
        transport: "http".to_string(),
        request_id: None,
    };
    Ok(Json(state.db.begin_sql_transaction(&audit_context)?))
}

async fn sql_transaction_execute(
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Extension(permission): Extension<Permission>,
    Query(budget): Query<SqlBudgetQuery>,
    Json(request): Json<chirondb_core::SqlExecutionRequest>,
) -> Response {
    if let Err(error) = crate::sql_security::authorize_request(&state.db, &permission, &request) {
        return ApiError::from(error).into_response();
    }
    let audit_context = chirondb_core::audit::AuditContext {
        principal_id: actor_name(&permission),
        tenant_id: permission.tenant_id.clone(),
        transport: "http".to_string(),
        request_id: request.retry_id.clone(),
    };
    let db = state.db.clone();
    match crate::request_cancel::run_cancellable(
        crate::request_cancel::budget_from_millis(budget.budget_ms),
        move |cancelled| {
            db.execute_sql_transaction_cancellable_owned(
                &handle,
                request,
                &audit_context,
                cancelled,
            )
        },
    )
    .await
    {
        Ok(response) => sql_owned_response(response),
        Err(error) => ApiError::from(error).into_response(),
    }
}

async fn sql_transaction_commit(
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Extension(permission): Extension<Permission>,
) -> Response {
    if let Err(error) =
        crate::sql_security::authorize_legacy(&state.db, &permission, crate::rbac::Action::Write)
    {
        return ApiError::from(error).into_response();
    }
    let audit_context = chirondb_core::audit::AuditContext {
        principal_id: actor_name(&permission),
        tenant_id: permission.tenant_id.clone(),
        transport: "http".to_string(),
        request_id: Some(handle.clone()),
    };
    match state
        .db
        .commit_sql_transaction_owned(&handle, &audit_context)
    {
        Ok(response) => sql_owned_response(response),
        Err(error) => ApiError::from(error).into_response(),
    }
}

async fn sql_transaction_rollback(
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Extension(permission): Extension<Permission>,
) -> Result<Json<chirondb_core::SqlTransactionHandleResponse>, ApiError> {
    let audit_context = chirondb_core::audit::AuditContext {
        principal_id: actor_name(&permission),
        tenant_id: permission.tenant_id.clone(),
        transport: "http".to_string(),
        request_id: Some(handle.clone()),
    };
    Ok(Json(
        state.db.rollback_sql_transaction(&handle, &audit_context)?,
    ))
}

async fn metrics(State(state): State<AppState>) -> Response {
    state.db.refresh_metrics();
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        observability::init_metrics().render(),
    )
        .into_response()
}

async fn create_collection(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Json(config): Json<CollectionConfig>,
) -> Result<Json<CollectionConfig>, Response> {
    let db = &state.db;
    if !perm.allows_collection(&config.name) {
        return Err(coded_error(
            StatusCode::FORBIDDEN,
            "collection is outside the principal allowlist",
            "security.forbidden",
            false,
        ));
    }
    if let Some(limit) = perm.max_collections {
        let current_count = if perm.is_restricted() {
            db.list_collections()
                .iter()
                .filter(|c| perm.allows_collection(&c.name))
                .count()
        } else {
            db.list_collections().len()
        };
        if current_count >= limit {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": format!("collection quota exceeded: limit is {limit}"),
                    "code": "collection.quota_exceeded",
                    "retryable": false,
                })),
            )
                .into_response());
        }
    }
    let created = db
        .create_collection(config)
        .map_err(ApiError::from)
        .map_err(IntoResponse::into_response)?;
    state.events.publish(ServerEvent::CollectionCreated {
        name: created.name.clone(),
    });
    Ok(Json(created))
}

async fn list_collections(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
) -> Json<Vec<CollectionConfig>> {
    let all = state.db.list_collections();
    if perm.is_restricted() {
        Json(
            all.into_iter()
                .filter(|c| perm.allows_collection(&c.name))
                .collect(),
        )
    } else {
        Json(all)
    }
}

async fn delete_collection(
    State(state): State<AppState>,
    Path(collection): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let name = state.db.delete_collection(&collection)?;
    state
        .events
        .publish(ServerEvent::CollectionDeleted { name: name.clone() });
    Ok(Json(json!({ "deleted": name })))
}

async fn update_payload_schema(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    Json(request): Json<UpdatePayloadSchemaRequest>,
) -> Result<Json<CollectionConfig>, ApiError> {
    Ok(Json(state.db.update_payload_schema(
        &collection,
        request.payload_schema,
    )?))
}

async fn upsert_points(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    headers: HeaderMap,
    Json(request): Json<UpsertPoints>,
) -> impl IntoResponse {
    if request.points.len() > crate::MAX_UPSERT_POINTS_PER_REQUEST {
        return ApiError::from(GaussError::ResourceExhausted(format!(
            "upsert contains {} points; maximum is {}",
            request.points.len(),
            crate::MAX_UPSERT_POINTS_PER_REQUEST
        )))
        .into_response();
    }
    let wait = request.wait;
    let scope = perm.tenant_scope(perm.id.clone());
    let structural = match structural_embedding_headers(&headers) {
        Ok(structural) => structural,
        Err(error) => return ApiError::from(error).into_response(),
    };
    if let Some(unsafe_reason) = structural {
        match state.db.upsert_structural_scoped(
            &collection,
            request.points,
            wait,
            &scope,
            unsafe_reason.as_deref(),
        ) {
            Ok(receipt) => {
                let status = if wait {
                    StatusCode::OK
                } else {
                    StatusCode::ACCEPTED
                };
                return (
                    status,
                    Json(json!({
                        "total": receipt.total,
                        "operation_lsn": receipt.operation_lsn,
                        "unsafe_override_audited": receipt.unsafe_override_audited,
                    })),
                )
                    .into_response();
            }
            Err(error) => return ApiError::from(error).into_response(),
        }
    }
    match state
        .db
        .upsert_scoped(&collection, request.points, wait, &scope)
    {
        Ok(total) => {
            let status = if wait {
                StatusCode::OK
            } else {
                StatusCode::ACCEPTED
            };
            (status, Json(json!({ "total": total }))).into_response()
        }
        Err(e) => ApiError::from(e).into_response(),
    }
}

const STRUCTURAL_POINTS_HEADER: &str = "x-chiron-structural-points";
const UNSAFE_STRUCTURAL_REASON_HEADER: &str = "x-chiron-unsafe-structural-embedding-reason";

/// `None` means this is a compatibility/generic point write. `Some(None)` is
/// a safe structural write; `Some(Some(reason))` is the explicit audited
/// exception. The reason is URL-safe base64 so Unicode text never becomes an
/// invalid HTTP header value.
fn structural_embedding_headers(headers: &HeaderMap) -> crate::Result<Option<Option<String>>> {
    let structural = match headers.get(STRUCTURAL_POINTS_HEADER) {
        None => false,
        Some(value) if value.as_bytes() == b"1" => true,
        Some(_) => {
            return Err(GaussError::InvalidRequest(format!(
                "{STRUCTURAL_POINTS_HEADER} must be 1"
            )));
        }
    };
    let encoded_reason = headers.get(UNSAFE_STRUCTURAL_REASON_HEADER);
    if !structural {
        if encoded_reason.is_some() {
            return Err(GaussError::InvalidRequest(format!(
                "{UNSAFE_STRUCTURAL_REASON_HEADER} requires {STRUCTURAL_POINTS_HEADER}: 1"
            )));
        }
        return Ok(None);
    }
    let Some(encoded_reason) = encoded_reason else {
        return Ok(Some(None));
    };
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded_reason.as_bytes())
        .map_err(|_| {
            GaussError::InvalidRequest(format!(
                "{UNSAFE_STRUCTURAL_REASON_HEADER} must be URL-safe base64 without padding"
            ))
        })?;
    let reason = String::from_utf8(decoded).map_err(|_| {
        GaussError::InvalidRequest(format!(
            "{UNSAFE_STRUCTURAL_REASON_HEADER} must decode to UTF-8"
        ))
    })?;
    Ok(Some(Some(reason)))
}

#[derive(Clone, Copy, Debug, Default, serde::Deserialize)]
struct GraphWaitQuery {
    wait: Option<bool>,
}

impl GraphWaitQuery {
    fn wait(self) -> bool {
        self.wait.unwrap_or(true)
    }
}

#[derive(Debug, serde::Deserialize)]
struct GraphTypeConfigurationBody {
    #[serde(default)]
    weight_property: Option<String>,
    #[serde(default = "default_graph_wait")]
    wait: bool,
}

#[derive(Debug, serde::Deserialize)]
struct GraphRelateBody {
    #[serde(flatten)]
    request: RelateRequest,
    #[serde(default = "default_graph_wait")]
    wait: bool,
}

#[derive(Debug, serde::Deserialize)]
struct GraphRelateBatchBody {
    #[serde(flatten)]
    request: RelateBatchRequest,
    #[serde(default = "default_graph_wait")]
    wait: bool,
}

#[derive(Debug, serde::Deserialize)]
struct GraphEdgePropertiesBody {
    #[serde(default)]
    properties: serde_json::Value,
    #[serde(default = "default_graph_wait")]
    wait: bool,
}

const fn default_graph_wait() -> bool {
    true
}

fn graph_mutation_status(wait: bool) -> StatusCode {
    if wait {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    }
}

fn require_graph_capability(
    db: &Db,
    perm: &Permission,
    capability: GraphCapability,
    collection: &str,
) -> Result<(), ApiError> {
    if let Err(error) = authorize_graph(perm, capability, collection) {
        db.audit_access_event(
            "authorization",
            "http_graph_authorize",
            "denied",
            Some(collection),
            &perm.id,
            perm.tenant_id.as_deref(),
            "http",
            None,
            Some("graph.permission_denied"),
        )?;
        return Err(ApiError::graph_forbidden(format!(
            "{} is required for collection '{collection}': {error:?}",
            capability.as_str()
        )));
    }
    Ok(())
}

async fn enable_graph(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Query(wait): Query<GraphWaitQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Admin, &collection)?;
    let wait = wait.wait();
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state
        .db
        .set_graph_lifecycle_scoped(&collection, true, wait, &scope)?;
    Ok((graph_mutation_status(wait), Json(result)))
}

async fn drop_graph(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Query(wait): Query<GraphWaitQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Admin, &collection)?;
    let wait = wait.wait();
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state
        .db
        .set_graph_lifecycle_scoped(&collection, false, wait, &scope)?;
    Ok((graph_mutation_status(wait), Json(result)))
}

async fn list_graph_types(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Read, &collection)?;
    let scope = perm.tenant_scope(perm.id.clone());
    let edge_types = state.db.list_edge_types_scoped(&collection, &scope)?;
    Ok(Json(json!({ "edge_types": edge_types })))
}

async fn configure_graph_type(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, edge_type)): Path<(String, String)>,
    Json(body): Json<GraphTypeConfigurationBody>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(
        &state.db,
        &perm,
        GraphCapability::TypeConfigure,
        &collection,
    )?;
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state.db.configure_edge_type_scoped(
        &collection,
        ConfigureEdgeTypeRequest {
            name: edge_type,
            weight_property: body.weight_property,
        },
        body.wait,
        &scope,
    )?;
    Ok((graph_mutation_status(body.wait), Json(result)))
}

async fn relate_graph(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(body): Json<GraphRelateBody>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state
        .db
        .relate_scoped(&collection, body.request, body.wait, &scope)?;
    Ok((graph_mutation_status(body.wait), Json(result)))
}

async fn relate_graph_batch(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    work: Option<Extension<Arc<crate::auth::WorkPermit>>>,
    Json(body): Json<GraphRelateBatchBody>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    let scope = perm.tenant_scope(perm.id.clone());
    let wait = body.wait;
    let db = state.db.clone();
    let result = run_blocking(move || {
        // Blocking commits continue after an HTTP disconnect. Admission must
        // cover that work until it finishes, including an ambiguous ACK.
        let _work = work;
        db.relate_batch_scoped(&collection, body.request, wait, &scope)
    })
    .await?;
    Ok((graph_mutation_status(wait), Json(result)))
}

async fn unrelate_graph(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, edge_id)): Path<(String, String)>,
    Query(wait): Query<GraphWaitQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    let wait = wait.wait();
    let scope = perm.tenant_scope(perm.id.clone());
    let edge_id = EdgeToken::from_encoded(edge_id);
    let (receipt, deleted) =
        state
            .db
            .unrelate_many_scoped(&collection, &[edge_id], wait, &scope)?;
    Ok((
        graph_mutation_status(wait),
        Json(json!({ "deleted": deleted, "receipt": receipt })),
    ))
}

async fn merge_graph_edge_properties(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, edge_id)): Path<(String, String)>,
    Json(body): Json<GraphEdgePropertiesBody>,
) -> Result<impl IntoResponse, ApiError> {
    update_graph_edge_properties(
        state,
        perm,
        collection,
        edge_id,
        body,
        EdgePropertyMode::Merge,
    )
    .await
}

async fn replace_graph_edge_properties(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, edge_id)): Path<(String, String)>,
    Json(body): Json<GraphEdgePropertiesBody>,
) -> Result<impl IntoResponse, ApiError> {
    update_graph_edge_properties(
        state,
        perm,
        collection,
        edge_id,
        body,
        EdgePropertyMode::Replace,
    )
    .await
}

async fn update_graph_edge_properties(
    state: AppState,
    perm: Permission,
    collection: String,
    edge_id: String,
    body: GraphEdgePropertiesBody,
    mode: EdgePropertyMode,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    let scope = perm.tenant_scope(perm.id.clone());
    let receipt = state.db.update_edge_scoped(
        &collection,
        &EdgeToken::from_encoded(edge_id),
        UpdateEdgeRequest {
            mode,
            properties: body.properties,
        },
        body.wait,
        &scope,
    )?;
    Ok((graph_mutation_status(body.wait), Json(receipt)))
}

async fn traverse_graph(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<GraphTraversalQueryRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Read, &collection)?;
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state
        .db
        .traverse_query_scoped(&collection, request, &scope)?;
    Ok(Json(json!(result)))
}

async fn open_graph_deferred_session(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Query(wait): Query<GraphWaitQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    let wait = wait.wait();
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state
        .db
        .open_deferred_graph_session_scoped(&collection, wait, &scope)?;
    Ok((graph_mutation_status(wait), Json(result)))
}

async fn upsert_graph_deferred_points(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, session_id)): Path<(String, String)>,
    Json(request): Json<UpsertPoints>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    if request.points.len() > crate::MAX_UPSERT_POINTS_PER_REQUEST {
        return Err(GaussError::ResourceExhausted(format!(
            "upsert contains {} points; maximum is {}",
            request.points.len(),
            crate::MAX_UPSERT_POINTS_PER_REQUEST
        ))
        .into());
    }
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state.db.upsert_deferred_scoped(
        &collection,
        &GraphDeferredSessionId::from_encoded(session_id),
        request.points,
        request.wait,
        &scope,
    )?;
    Ok((graph_mutation_status(request.wait), Json(result)))
}

async fn relate_graph_deferred(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, session_id)): Path<(String, String)>,
    Json(body): Json<GraphRelateBody>,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    let scope = perm.tenant_scope(perm.id.clone());
    let result = state.db.relate_deferred_scoped(
        &collection,
        &GraphDeferredSessionId::from_encoded(session_id),
        body.request,
        body.wait,
        &scope,
    )?;
    Ok((graph_mutation_status(body.wait), Json(result)))
}

async fn commit_graph_deferred_session(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, session_id)): Path<(String, String)>,
    Query(wait): Query<GraphWaitQuery>,
) -> Result<impl IntoResponse, ApiError> {
    finish_graph_deferred_session(state, perm, collection, session_id, wait.wait(), true).await
}

async fn abort_graph_deferred_session(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path((collection, session_id)): Path<(String, String)>,
    Query(wait): Query<GraphWaitQuery>,
) -> Result<impl IntoResponse, ApiError> {
    finish_graph_deferred_session(state, perm, collection, session_id, wait.wait(), false).await
}

async fn finish_graph_deferred_session(
    state: AppState,
    perm: Permission,
    collection: String,
    session_id: String,
    wait: bool,
    commit: bool,
) -> Result<impl IntoResponse, ApiError> {
    require_graph_capability(&state.db, &perm, GraphCapability::Write, &collection)?;
    let scope = perm.tenant_scope(perm.id.clone());
    let session_id = GraphDeferredSessionId::from_encoded(session_id);
    let result = if commit {
        state
            .db
            .commit_deferred_graph_session_scoped(&collection, &session_id, wait, &scope)?
    } else {
        state
            .db
            .abort_deferred_graph_session_scoped(&collection, &session_id, wait, &scope)?
    };
    Ok((graph_mutation_status(wait), Json(result)))
}

async fn delete_points(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<DeletePoints>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = perm.tenant_scope(perm.id.clone());
    let deleted = state.db.delete_scoped(&collection, &request.ids, &scope)?;
    Ok(Json(json!({ "deleted": deleted })))
}

/// Run a CPU-bound DB operation on the blocking thread pool so the tokio worker
/// stays free to accept the next request.  Joins back into the async runtime;
/// a panic in the closure maps to a 500 (`GaussError::Io`).
async fn run_blocking<T, F>(f: F) -> Result<T, ApiError>
where
    F: FnOnce() -> crate::Result<T> + Send + 'static,
    T: Send + 'static,
{
    let result = tokio::task::spawn_blocking(f).await.map_err(|err| {
        ApiError::from(GaussError::Io(std::io::Error::other(format!(
            "search task panicked: {err}"
        ))))
    })?;
    result.map_err(ApiError::from)
}

async fn search(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<SearchRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if request.graph.is_some() {
        require_graph_capability(&state.db, &perm, GraphCapability::Read, &collection)?;
    }
    // Phase 2A: `Db::search` is a synchronous, in-memory HNSW/RaBitQ
    // traversal — no async I/O, no non-`Send` guards, finishes in
    // microseconds to a few milliseconds. Calling it directly on the
    // axum task removes the `tokio::task::spawn_blocking` submit/join
    // overhead (~20–50 µs per request at c=80, 2–5% of wall time).
    // See `gaussdb_server::dispatch` for the contract.
    let db = state.db.clone();
    let scope = perm.tenant_scope(perm.id.clone());
    let response =
        dispatch::dispatch_search(move || db.search_scoped(&collection, request, &scope))
            .map_err(ApiError::from)?;
    Ok(Json(json!(response)))
}

/// PA-5: batch search alias. Accepts `{ "searches": [SearchRequest, ...] }`,
/// returns `{ "responses": [SearchResponse, ...] }`. Shape mirrors the
/// Qdrant client convention; internally maps to `Db::multi_search` with
/// no fusion. Branches execute in parallel via rayon.
///
/// Phase 2A: same dispatch path as [`search`] — direct call on the
/// axum task instead of `tokio::task::spawn_blocking`.
async fn search_batch(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<BatchSearchRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if request.searches.iter().any(|search| search.graph.is_some()) {
        require_graph_capability(&state.db, &perm, GraphCapability::Read, &collection)?;
    }
    let db = state.db.clone();
    let multi = MultiSearchRequest {
        searches: request.searches,
        fusion: None,
        fused_k: None,
        weights: Vec::new(),
    };
    let scope = perm.tenant_scope(perm.id.clone());
    let response =
        dispatch::dispatch_multi_search(move || db.multi_search_scoped(&collection, multi, &scope))
            .map_err(ApiError::from)?;
    Ok(Json(json!({ "responses": response.results })))
}

#[derive(serde::Deserialize)]
struct BatchSearchRequest {
    searches: Vec<SearchRequest>,
}

/// PB-3: stream search hits as SSE events. Same total search latency as
/// `/search`, but the response headers and first-hit byte go out as soon
/// as the search completes, so high-k callers (k≥100) can start parsing
/// before the whole array materialises in the client.
///
/// Events:
///   - `data: <SearchHit JSON>` — one per hit, in top-k order
///   - `data: {"meta": {"searched": N, "degraded": bool, "elapsed_ms": N}}`
///     after the last hit
///   - `data: done` terminator
async fn search_stream(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<SearchRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>>, ApiError> {
    if request.graph.is_some() {
        require_graph_capability(&state.db, &perm, GraphCapability::Read, &collection)?;
    }
    let db = state.db.clone();
    let scope = perm.tenant_scope(perm.id.clone());
    let (tx, rx) = mpsc::channel::<Result<Event, std::convert::Infallible>>(128);
    tokio::task::spawn_blocking(
        move || match db.search_scoped(&collection, request, &scope) {
            Ok(response) => {
                for hit in &response.hits {
                    let payload = serde_json::to_string(hit).unwrap_or_else(|_| "{}".to_string());
                    let _ = block_on(tx.send(Ok(Event::default().data(payload))));
                }
                let meta = json!({
                    "meta": {
                        "searched": response.searched,
                        "degraded": response.degraded,
                        "elapsed_ms": response.elapsed_ms,
                    }
                });
                let _ = block_on(tx.send(Ok(Event::default().data(meta.to_string()))));
                let _ = block_on(tx.send(Ok(Event::default().data("done"))));
            }
            Err(error) => {
                let err = json!({ "error": error.to_string() });
                let _ = block_on(tx.send(Ok(Event::default().data(err.to_string()))));
                let _ = block_on(tx.send(Ok(Event::default().data("done"))));
            }
        },
    );
    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default()))
}

async fn text_hybrid_search(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<crate::TextHybridSearchRequest>,
) -> Result<Json<crate::SearchResponse>, ApiError> {
    let scope = perm.tenant_scope(perm.id.clone());
    // A disconnected client stops its search; `budget_ms` in the body still
    // bounds it while the client waits.
    let response = crate::request_cancel::run_cancellable(None, move |cancelled| {
        state.db.text_hybrid_search_request_cancellable_scoped(
            &collection,
            request,
            &scope,
            &cancelled,
        )
    })
    .await?;
    Ok(Json(response))
}

async fn hybrid_search(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<HybridSearchRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if request.graph.is_some() {
        require_graph_capability(&state.db, &perm, GraphCapability::Read, &collection)?;
    }
    let db = state.db.clone();
    let scope = perm.tenant_scope(perm.id.clone());
    let response =
        run_blocking(move || db.hybrid_search_scoped(&collection, request, &scope)).await?;
    Ok(Json(json!(response)))
}

async fn multi_search(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<MultiSearchRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if request.searches.iter().any(|search| search.graph.is_some()) {
        require_graph_capability(&state.db, &perm, GraphCapability::Read, &collection)?;
    }
    let db = state.db.clone();
    let scope = perm.tenant_scope(perm.id.clone());
    let response =
        run_blocking(move || db.multi_search_scoped(&collection, request, &scope)).await?;
    Ok(Json(json!(response)))
}

async fn recommend(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<RecommendRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db = state.db.clone();
    let scope = perm.tenant_scope(perm.id.clone());
    let response = run_blocking(move || db.recommend_scoped(&collection, request, &scope)).await?;
    Ok(Json(json!(response)))
}

async fn rerank(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<RerankRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db = state.db.clone();
    let scope = perm.tenant_scope(perm.id.clone());
    let response = run_blocking(move || db.rerank_scoped(&collection, request, &scope)).await?;
    Ok(Json(json!(response)))
}

async fn count(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<CountRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = perm.tenant_scope(perm.id.clone());
    Ok(Json(json!(state.db.count_scoped(
        &collection,
        request.filter,
        &scope
    )?)))
}

async fn index_status(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut status = state.db.index_status(&collection)?;
    if !perm.sees_installation_aggregates(state.db.tenant_enforcement()) {
        // The collection's totals span every tenant. A tenant-scoped reader
        // gets its own row count, the same number `count` would give it, and
        // an indexed count clamped to it, so no other tenant's volume leaks.
        let scope = perm.tenant_scope(perm.id.clone());
        let own = state.db.count_scoped(&collection, None, &scope)?.count;
        status.indexed_points = status.indexed_points.min(own);
        status.total_points = own;
    }
    Ok(Json(json!(status)))
}

async fn scroll(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<ScrollRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = perm.tenant_scope(perm.id.clone());
    Ok(Json(json!(state.db.scroll_scoped(
        &collection,
        request.offset.as_deref(),
        request.limit,
        request.filter,
        &scope
    )?)))
}

async fn compact(
    State(state): State<AppState>,
    Path(collection): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let resp = state.db.compact_collection(&collection)?;
    state.events.publish(ServerEvent::Compacted {
        collection: collection.clone(),
    });
    Ok(Json(json!(resp)))
}

/// PC-3: build the per-collection (ef_search, recall) calibration curve.
/// Body: `{ "k": usize, "samples": usize }` (both optional; defaults k=10,
/// samples=32). Returns `{ "curve": [[ef_search, recall], ...] }` sorted
/// ascending by ef_search.
async fn calibrate(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    Json(request): Json<CalibrateRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db = state.db.clone();
    let k = request.k.unwrap_or(10);
    let samples = request.samples.unwrap_or(32);
    let curve = run_blocking(move || db.calibrate_collection(&collection, k, samples)).await?;
    Ok(Json(json!({ "curve": curve })))
}

#[derive(serde::Deserialize, Default)]
struct CalibrateRequest {
    #[serde(default)]
    k: Option<usize>,
    #[serde(default)]
    samples: Option<usize>,
}

async fn tier_cold(
    State(state): State<AppState>,
    Path(collection): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(json!(state.db.tier_collection_to_cold(&collection)?)))
}

async fn prune_wal_archive(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    Json(request): Json<PruneWalArchiveRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(json!(
        state
            .db
            .prune_wal_archive(&collection, request.retain_last)?
    )))
}

async fn snapshot(
    State(state): State<AppState>,
    Json(request): Json<SnapshotRequest>,
) -> Result<Json<StatusResponse>, ApiError> {
    let path = storage_path(&state.storage_policy, &request.path)?;
    state.db.snapshot(&path)?;
    state.events.publish(ServerEvent::Snapshot {
        path: path.display().to_string(),
    });
    Ok(Json(StatusResponse {
        status: "snapshotted".to_string(),
    }))
}

async fn restore(
    State(state): State<AppState>,
    Json(request): Json<RestoreRequest>,
) -> Result<Json<StatusResponse>, ApiError> {
    let path = storage_path(&state.storage_policy, &request.path)?;
    let wal_restore_archive_dir = request
        .wal_restore_archive_dir
        .as_deref()
        .map(|path| storage_path(&state.storage_policy, path))
        .transpose()?;
    let wal_restore_object_store = restore_object_store_config(
        &state.storage_policy,
        request.wal_restore_object_store_dir.as_deref(),
        request.wal_restore_object_store_url.as_deref(),
    )?;
    state.db.restore_to_wal_targets_with_archive_sources(
        &path,
        &request.target_wal_lsns,
        &request.target_wal_unix_ms,
        wal_restore_archive_dir.as_deref(),
        wal_restore_object_store.as_ref(),
    )?;
    state.events.publish(ServerEvent::Restored {
        path: path.display().to_string(),
    });
    Ok(Json(StatusResponse {
        status: "restored".to_string(),
    }))
}

fn restore_object_store_config(
    storage_policy: &StoragePolicy,
    store_dir: Option<&str>,
    store_url: Option<&str>,
) -> Result<Option<ColdObjectStoreConfig>, ApiError> {
    let store_dir = store_dir.filter(|value| !value.is_empty());
    let store_url = store_url.filter(|value| !value.is_empty());
    if store_dir.is_some() && store_url.is_some() {
        return Err(GaussError::InvalidRequest(
            "set only one of wal_restore_object_store_dir or wal_restore_object_store_url"
                .to_string(),
        )
        .into());
    }
    if let Some(url) = store_url {
        let url = storage_policy
            .resolve_url(url)
            .map_err(storage_policy_error)?;
        return Ok(Some(ColdObjectStoreConfig::Url(url)));
    }
    store_dir
        .map(|dir| storage_path(storage_policy, dir).map(ColdObjectStoreConfig::LocalDir))
        .transpose()
}

fn storage_path(policy: &StoragePolicy, path: &str) -> Result<PathBuf, ApiError> {
    policy.resolve_path(path).map_err(storage_policy_error)
}

fn storage_policy_error(error: impl std::fmt::Display) -> ApiError {
    GaussError::InvalidRequest(error.to_string()).into()
}

async fn get_points(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<GetPointsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = perm.tenant_scope(perm.id.clone());
    let points = state
        .db
        .get_points_scoped(&collection, &request.ids, &scope)?;
    Ok(Json(json!({ "points": points })))
}

async fn set_payload(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<SetPayloadRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = perm.tenant_scope(perm.id.clone());
    let point = state.db.set_payload_scoped(
        &collection,
        &request.id,
        request.payload,
        request.merge,
        &scope,
    )?;
    Ok(Json(json!({ "point": point })))
}

async fn delete_by_filter(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Path(collection): Path<String>,
    Json(request): Json<DeleteByFilterRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = perm.tenant_scope(perm.id.clone());
    let deleted = state.db.delete_by_filter_scoped(
        &collection,
        &request.filter,
        request.match_all,
        &scope,
    )?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn shard_move(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    state.db.audit_admin_event(
        "shard_move",
        json!({
            "mode": "single_node_noop",
            "transport": "http",
        }),
    )?;
    Ok(Json(json!({
        "status": "accepted",
        "mode": "single_node",
        "message": "single-node shard move is a no-op in this implementation"
    })))
}

// ---------- SSE progress endpoints ----------

fn sse_event(stage: &str, pct: u8) -> Result<Event, std::convert::Infallible> {
    Ok(Event::default().data(json!({ "stage": stage, "pct": pct }).to_string()))
}

fn sse_done(elapsed_ms: u128) -> Result<Event, std::convert::Infallible> {
    Ok(Event::default()
        .event("done")
        .data(json!({ "pct": 100, "elapsed_ms": elapsed_ms }).to_string()))
}

fn sse_error(message: String) -> Result<Event, std::convert::Infallible> {
    Ok(Event::default()
        .event("error")
        .data(json!({ "error": message }).to_string()))
}

fn progress_stream<F>(work: F) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>>
where
    F: FnOnce(&mpsc::Sender<(String, u8)>) -> Result<(), GaussError> + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<(String, u8)>(16);
    let (out_tx, out_rx) = mpsc::channel::<Result<Event, std::convert::Infallible>>(32);
    let started = std::time::Instant::now();

    std::thread::spawn(move || {
        let stage_out = out_tx.clone();
        let forward = std::thread::spawn(move || {
            let mut rx = rx;
            while let Some((stage, pct)) = block_on(rx.recv()) {
                if block_on(stage_out.send(sse_event(&stage, pct))).is_err() {
                    break;
                }
            }
        });
        let result = work(&tx);
        drop(tx);
        let _ = forward.join();
        let elapsed = started.elapsed().as_millis();
        let final_event = match result {
            Ok(()) => sse_done(elapsed),
            Err(error) => sse_error(error.to_string()),
        };
        let _ = block_on(out_tx.send(final_event));
    });

    Sse::new(ReceiverStream::new(out_rx)).keep_alive(KeepAlive::default())
}

async fn compact_stream(
    State(state): State<AppState>,
    Path(collection): Path<String>,
) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>> {
    let db = state.db.clone();
    let events = state.events.clone();
    let coll_name = collection.clone();
    progress_stream(move |tx: &mpsc::Sender<(String, u8)>| {
        let _ = block_on(tx.send(("starting".to_string(), 5)));
        let _ = block_on(tx.send(("sealing_wal".to_string(), 20)));
        let _ = block_on(tx.send(("building_index".to_string(), 60)));
        db.compact_collection(&coll_name)?;
        let _ = block_on(tx.send(("writing_segment".to_string(), 95)));
        events.publish(ServerEvent::Compacted {
            collection: coll_name,
        });
        Ok(())
    })
}

async fn snapshot_stream(
    State(state): State<AppState>,
    Json(request): Json<SnapshotRequest>,
) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>> {
    let db = state.db.clone();
    let events = state.events.clone();
    let path = storage_path(&state.storage_policy, &request.path);
    progress_stream(move |tx: &mpsc::Sender<(String, u8)>| {
        let path = path.map_err(ApiError::into_core)?;
        let _ = block_on(tx.send(("starting".to_string(), 5)));
        let _ = block_on(tx.send(("hardlink_copy".to_string(), 50)));
        db.snapshot(&path)?;
        let _ = block_on(tx.send(("marker_written".to_string(), 95)));
        events.publish(ServerEvent::Snapshot {
            path: path.display().to_string(),
        });
        Ok(())
    })
}

async fn restore_stream(
    State(state): State<AppState>,
    Json(request): Json<RestoreRequest>,
) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>> {
    let db = state.db.clone();
    let events = state.events.clone();
    let storage_policy = state.storage_policy.clone();
    let path = storage_path(&storage_policy, &request.path);
    let wal_restore_archive_dir = request
        .wal_restore_archive_dir
        .as_deref()
        .map(|path| storage_path(&storage_policy, path))
        .transpose();
    let store_dir = request.wal_restore_object_store_dir.clone();
    let store_url = request.wal_restore_object_store_url.clone();
    let target_lsns = request.target_wal_lsns.clone();
    let target_unix_ms = request.target_wal_unix_ms.clone();
    progress_stream(move |tx: &mpsc::Sender<(String, u8)>| {
        let path = path.map_err(ApiError::into_core)?;
        let wal_restore_archive_dir = wal_restore_archive_dir.map_err(ApiError::into_core)?;
        let _ = block_on(tx.send(("starting".to_string(), 5)));
        let wal_restore_object_store = match restore_object_store_config(
            &storage_policy,
            store_dir.as_deref(),
            store_url.as_deref(),
        ) {
            Ok(value) => value,
            Err(api_error) => return Err(api_error.into_core()),
        };
        let _ = block_on(tx.send(("copying_data".to_string(), 40)));
        db.restore_to_wal_targets_with_archive_sources(
            &path,
            &target_lsns,
            &target_unix_ms,
            wal_restore_archive_dir.as_deref(),
            wal_restore_object_store.as_ref(),
        )?;
        let _ = block_on(tx.send(("wal_replay".to_string(), 95)));
        events.publish(ServerEvent::Restored {
            path: path.display().to_string(),
        });
        Ok(())
    })
}

// ---------- WebSocket endpoints ----------

async fn ws_events(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| ws_events_loop(socket, state.events.clone()))
}

async fn ws_events_loop(mut socket: WebSocket, events: EventHub) {
    let mut rx = events.subscribe();
    loop {
        tokio::select! {
            event = rx.recv() => match event {
                Ok(event) => {
                    let payload = match serde_json::to_string(&event) {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    if socket.send(Message::Text(payload.into())).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_))) | None => break,
                Some(Err(_)) => break,
                _ => {}
            }
        }
    }
}

async fn ws_metrics(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| {
        ws_metrics_loop(socket, state.db.clone(), state.ws_metrics_interval)
    })
}

async fn ws_metrics_loop(mut socket: WebSocket, db: Db, interval: Duration) {
    let mut tick = tokio::time::interval(interval);
    let handle = observability::init_metrics();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                db.refresh_metrics();
                let snapshot = handle.render();
                let payload = json!({ "metrics": snapshot, "ts_ms": now_ms() }).to_string();
                if socket.send(Message::Text(payload.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_))) | None => break,
                Some(Err(_)) => break,
                _ => {}
            }
        }
    }
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

// ---------- Error ----------

// ---------------------------------------------------------------------------
// ChironQL
// ---------------------------------------------------------------------------

fn ml_error_response(error: crate::ml_runtime::MlError) -> Response {
    let status = match error.code {
        "chironql.ml_tenant_unsupported"
        | "chironql.ml_protected_denied"
        | "chironql.permission_denied" => StatusCode::FORBIDDEN,
        "chironql.ml_not_found" => StatusCode::NOT_FOUND,
        "chironql.ml_not_ready"
        | "chironql.ml_stale_cursor"
        | "chironql.ml_refresh_running"
        | "chironql.ml_invalid_source"
        | "chironql.ml_definition_conflict"
        | "chironql.ml_publication_rejected"
        | "chironql.ml_name_conflict" => StatusCode::CONFLICT,
        "chironql.ml_invalid_job"
        | "chironql.ml_invalid_name"
        | "chironql.ml_invalid_page"
        | "chironql.ml_invalid_policy"
        | "chironql.ml_invalid_schema"
        | "chironql.ml_invalid_rows"
        | "chironql.ml_limit_exceeded" => StatusCode::BAD_REQUEST,
        "chironql.ml_worker_resource" => StatusCode::INSUFFICIENT_STORAGE,
        "chironql.ml_worker_timeout" => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    (
        status,
        Json(json!({"error": error.message, "code": error.code})),
    )
        .into_response()
}

async fn ml_set_refresh_policy(
    State(state): State<AppState>,
    Extension(permission): Extension<Permission>,
    Path(name): Path<String>,
    body: Result<
        Json<chirondb_types::MlRefreshPolicyRequest>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if state.db.identity_authority().is_some()
        || state.db.tenant_enforcement().blocks()
        || !permission.role.allows_write()
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Json(policy)) = body else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": "chironql.ml_invalid_policy",
                "error": "refresh policy requires only mode: manual or auto"
            })),
        )
            .into_response();
    };
    let actor = actor_name(&permission);
    match tokio::task::spawn_blocking(move || {
        crate::ml_runtime::set_refresh_policy(
            &state.db,
            &name,
            policy.mode,
            &actor,
            permission.tenant_id.as_deref(),
        )
    })
    .await
    {
        Ok(Ok(status)) => Json(status).into_response(),
        Ok(Err(error)) => ml_error_response(error),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn ml_refresh_status(
    State(state): State<AppState>,
    Extension(_permission): Extension<Permission>,
    Path(name): Path<String>,
) -> Response {
    if state.db.identity_authority().is_some() || state.db.tenant_enforcement().blocks() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match tokio::task::spawn_blocking(move || {
        crate::ml_runtime::get_refresh_status(&state.db, &name)
    })
    .await
    {
        Ok(Ok(status)) => Json(status).into_response(),
        Ok(Err(error)) => ml_error_response(error),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn ml_job(
    State(state): State<AppState>,
    Extension(_permission): Extension<Permission>,
    Path(id): Path<String>,
) -> Response {
    if state.db.tenant_enforcement().blocks() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match crate::ml_runtime::get_job(&state.db, &id) {
        Ok(job) => (StatusCode::OK, Json(job)).into_response(),
        Err(error) => ml_error_response(error),
    }
}

#[derive(serde::Deserialize)]
struct MlViewQuery {
    limit: Option<usize>,
    cursor: Option<String>,
}

async fn ml_view(
    State(state): State<AppState>,
    Extension(_permission): Extension<Permission>,
    Path(name): Path<String>,
    Query(query): Query<MlViewQuery>,
) -> Response {
    if state.db.tenant_enforcement().blocks() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match crate::ml_runtime::get_view(
        &state.db,
        &name,
        query.limit.unwrap_or(100),
        query.cursor.as_deref(),
    ) {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(error) => ml_error_response(error),
    }
}

async fn ml_drop_view(
    State(state): State<AppState>,
    Extension(permission): Extension<Permission>,
    Path(name): Path<String>,
) -> Response {
    if state.db.tenant_enforcement().blocks() || !permission.role.allows_write() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match crate::ml_runtime::drop_view(
        &state.db,
        &name,
        &actor_name(&permission),
        permission.tenant_id.as_deref(),
    ) {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(error) => ml_error_response(error),
    }
}

/// `POST /v1/chironql` - parse and execute one ChironQL statement.
///
/// Goes through the same `chironql_exec::execute` entry point as the embedded
/// console, so the two cannot drift. RBAC and collection scoping come from the
/// caller's `Permission`, exactly as they do for the REST handlers.
///
/// HTTP has no session: `USE` does not persist between requests, so the
/// collection travels in the request body. A `USE` statement is accepted and
/// answers with an empty result, but only a long-lived session (the console)
/// keeps it.
async fn chironql_execute(
    State(state): State<AppState>,
    Extension(perm): Extension<Permission>,
    Json(request): Json<ChironQlRequest>,
) -> Response {
    let db = state.db.clone();
    let mut session = Session {
        collection: request.collection.clone(),
        ..Session::default()
    };
    let mut ctx = ExecContext {
        db: &db,
        session: &mut session,
        role: perm.role,
        allowed_collections: collection_scope(&perm),
        want_trace: request.trace,
        confirm: request.confirm,
        parameters: request.parameters.clone(),
        idempotency_key: request.idempotency_key.clone(),
        retry_id: request.retry_id.clone(),
        // Built from the authenticated principal. Nothing the caller sent can
        // influence it.
        tenant: perm.tenant_scope(actor_name(&perm)),
    };

    match chironql_exec::execute_owned(&mut ctx, &request.query) {
        Ok(response) => match response.consume(|value| {
            crate::response_buffer::ResponseBuffer::json_native(&value, 8 * 1024 * 1024)
        }) {
            Ok(Ok(bytes)) => (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                axum::body::Bytes::from_owner(bytes),
            )
                .into_response(),
            Ok(Err(error)) | Err(error) => ApiError::from(error).into_response(),
        },
        Err(error) => chironql_error_response(error),
    }
}

/// `POST /v1/chironql/parse` - validate without executing.
///
/// The UI workspace shows a generated query before running it; checking that
/// query is a parse, not an execution. Without this endpoint the UI would have
/// to reimplement the grammar in TypeScript, which is the outcome the
/// server-side parser exists to prevent. Nothing here touches `Db`.
async fn chironql_parse(Json(request): Json<ChironQlRequest>) -> Response {
    match crate::chironql_parser::parse(&request.query) {
        Ok(statement) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "language_version": crate::chironql_parser::LANGUAGE_VERSION,
                "kind": match statement.class() {
                    crate::chironql_parser::StatementClass::Read => "read",
                    crate::chironql_parser::StatementClass::Write => "write",
                    crate::chironql_parser::StatementClass::Admin => "admin",
                },
                "class": match statement.class() {
                    crate::chironql_parser::StatementClass::Read => "read",
                    crate::chironql_parser::StatementClass::Write => "write",
                    crate::chironql_parser::StatementClass::Admin => "admin",
                },
                "statement": statement.kind_name(),
                "collection": statement.collection(),
                "domains": statement.domains(),
                "resources": {
                    "tables": statement.tables(),
                    "collections": statement.collections(),
                },
            })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": error.message,
                "code": error.code,
                "hint": error.hint,
                "position": error.position,
            })),
        )
            .into_response(),
    }
}

/// A stable, non-secret name for the audit record. The tenant identifies the
/// principal; the key value itself never appears in a log.
fn actor_name(perm: &Permission) -> String {
    perm.id.clone()
}

/// The collections this key may touch, or `None` when unrestricted.
fn collection_scope(perm: &Permission) -> Option<HashSet<String>> {
    if !perm.is_restricted() {
        return None;
    }
    Some(perm.allowed_collections().into_iter().collect())
}

/// ChironQL errors carry their own envelope - code, hint, caret position and
/// the trace up to the failing stage - so they do not go through `ApiError`,
/// which is shaped for `GaussError`.
fn chironql_error_response(error: ChironQlError) -> Response {
    let status = match error.code.as_str() {
        "chironql.permission_denied" => StatusCode::FORBIDDEN,
        "chironql.collection_not_found"
        | "chironql.collection_forbidden"
        | "chironql.point_not_found"
        | "chironql.vector_not_found"
        | "graph.endpoint_not_found"
        | "graph.edge_not_found"
        | "graph.type_unknown"
        | "graph.deferred_session_not_found" => StatusCode::NOT_FOUND,
        "chironql.not_implemented" => StatusCode::NOT_IMPLEMENTED,
        // The statement is well-formed and allowed; it is waiting on a
        // decision only the caller can make. 409 is the honest code for that.
        "chironql.confirmation_required"
        | "chironql.snapshot_changed"
        | "chironql.ml_refresh_running"
        | "chironql.ml_definition_conflict" => StatusCode::CONFLICT,
        "chironql.storage_corruption" | "chironql.io_error" | "chironql.engine_error" => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        "chironql.resource_exhausted" => StatusCode::INSUFFICIENT_STORAGE,
        "graph.overloaded" => StatusCode::TOO_MANY_REQUESTS,
        "chironql.storage_unavailable"
        | "chironql.snapshot_busy"
        | "chironql.ml_recovery_required"
        | "chironql.ml_commit_unknown"
        | "chironql.ml_recovering"
        | "chironql.ml_storage_unavailable"
        | "chironql.ml_resource_exhausted"
        | "graph.slo_unavailable"
        | "chironql.outcome_unknown" => StatusCode::SERVICE_UNAVAILABLE,
        "chironql.transaction_rejected" | "chironql.sql_row_precondition_failed" => {
            StatusCode::CONFLICT
        }
        // Everything else is a parse reject or a bad request: the caller's text
        // is wrong, and the body says exactly where.
        _ => StatusCode::BAD_REQUEST,
    };
    tracing::warn!(
        status = status.as_u16(),
        code = %error.code,
        query_id = %crate::log_sanitize::untrusted(&error.query_id),
        error = %crate::log_sanitize::untrusted(&error.error),
        "chironql statement failed"
    );
    (status, Json(error)).into_response()
}

#[derive(Debug)]
enum ApiError {
    Core(GaussError),
    GraphForbidden(String),
}

impl ApiError {
    fn graph_forbidden(message: impl Into<String>) -> Self {
        Self::GraphForbidden(message.into())
    }

    fn into_core(self) -> GaussError {
        match self {
            Self::Core(error) => error,
            Self::GraphForbidden(message) => GaussError::InvalidRequest(message),
        }
    }
}

impl From<GaussError> for ApiError {
    fn from(value: GaussError) -> Self {
        Self::Core(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let error = match self {
            Self::Core(error) => error,
            Self::GraphForbidden(message) => {
                tracing::warn!(
                    status = StatusCode::FORBIDDEN.as_u16(),
                    code = "graph.permission_denied",
                    error = %crate::log_sanitize::untrusted(&message),
                    "graph request denied"
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "forbidden",
                        "code": "graph.permission_denied",
                        "message": message,
                        "retryable": false,
                    })),
                )
                    .into_response();
            }
        };
        let status = match &error {
            GaussError::Security(error) => {
                use chirondb_core::security::SecurityError;
                match error {
                    SecurityError::Unauthenticated => StatusCode::UNAUTHORIZED,
                    SecurityError::Forbidden => StatusCode::FORBIDDEN,
                    SecurityError::NotFound => StatusCode::NOT_FOUND,
                    SecurityError::Conflict => StatusCode::CONFLICT,
                    SecurityError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
                    SecurityError::Invalid(_) => StatusCode::BAD_REQUEST,
                    SecurityError::BudgetExceeded => StatusCode::TOO_MANY_REQUESTS,
                }
            }
            GaussError::CollectionNotFound(_) | GaussError::PointNotFound(_) => {
                StatusCode::NOT_FOUND
            }
            GaussError::DuplicateKey
            | GaussError::CommitRejected { .. }
            | GaussError::SqlRowPreconditionFailed { .. } => StatusCode::CONFLICT,
            GaussError::CollectionExists(_)
            | GaussError::DimensionMismatch { .. }
            | GaussError::InvalidCollectionName(_)
            | GaussError::InvalidRequest(_)
            | GaussError::Sql(_) => StatusCode::BAD_REQUEST,
            GaussError::Graph(error) => graph_http_status(error.code),
            GaussError::ResourceExhausted(_) | GaussError::SqlLimitExceeded(_) => {
                StatusCode::INSUFFICIENT_STORAGE
            }
            GaussError::WalUnavailable(_)
            | GaussError::AuditUnavailable(_)
            | GaussError::CommitOutcomeUnknown { .. }
            | GaussError::DataDirLocked { .. } => StatusCode::SERVICE_UNAVAILABLE,
            GaussError::WalCorruption { .. }
            | GaussError::SegmentCorruption { .. }
            | GaussError::Io(_)
            | GaussError::Json(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        tracing::warn!(
            status = status.as_u16(),
            error = %crate::log_sanitize::untrusted(&error),
            "request failed"
        );
        let body = match &error {
            GaussError::Security(security) => {
                json!({ "code": security.code(), "error": security.to_string() })
            }
            GaussError::Graph(graph) => json!({
                "error": graph.to_string(),
                "code": graph.code.as_str(),
                "message": graph.message,
                "item_index": graph.item_index,
                "retry_after_ms": graph.retry_after_ms,
            }),
            GaussError::CommitRejected { transaction_id } => json!({
                "error": error.to_string(), "code": "transaction.rejected",
                "transaction_id": transaction_id, "retryable": false,
            }),
            GaussError::CommitOutcomeUnknown { transaction_id } => json!({
                "error": error.to_string(),
                "code": "transaction.outcome_unknown",
                "transaction_id": transaction_id,
            }),
            GaussError::WalUnavailable(message)
                if message.starts_with("server is shutting down") =>
            {
                json!({
                    "error": "server is shutting down",
                    "code": "server.shutting_down",
                    "retryable": true,
                })
            }
            _ => json!({ "error": error.to_string() }),
        };
        (status, Json(with_error_detail(body, error.detail()))).into_response()
    }
}

/// Adds the core classification ([`GaussError::detail`]) to a JSON error body.
/// Fields the body already has, such as `error` and an existing `code`, stay.
pub(crate) fn with_error_detail(
    mut body: serde_json::Value,
    detail: chirondb_core::error::ErrorDetail<'_>,
) -> serde_json::Value {
    if let Some(object) = body.as_object_mut() {
        object.entry("code").or_insert_with(|| detail.code.into());
        if let Some(sqlstate) = detail.sqlstate {
            object.insert("sqlstate".into(), sqlstate.into());
        }
        if let Some(constraint) = detail.constraint {
            object.insert("constraint".into(), constraint.into());
        }
        object
            .entry("retryable")
            .or_insert_with(|| detail.retryable.into());
    }
    body
}

/// JSON body for an error answered outside [`ApiError`], e.g. by the auth
/// layer: `{"error": <text>, "code": <code>, "retryable": <bool>}`.
pub(crate) fn coded_error(
    status: StatusCode,
    message: &str,
    code: &'static str,
    retryable: bool,
) -> Response {
    (
        status,
        Json(json!({ "error": message, "code": code, "retryable": retryable })),
    )
        .into_response()
}

fn graph_http_status(code: chirondb_types::graph::GraphErrorCode) -> StatusCode {
    use chirondb_types::graph::GraphErrorCode;

    match code {
        GraphErrorCode::EndpointNotFound
        | GraphErrorCode::EdgeNotFound
        | GraphErrorCode::TypeNotFound
        | GraphErrorCode::DeferredSessionNotFound => StatusCode::NOT_FOUND,
        GraphErrorCode::Overloaded => StatusCode::TOO_MANY_REQUESTS,
        GraphErrorCode::Cancelled => StatusCode::REQUEST_TIMEOUT,
        GraphErrorCode::SloUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        GraphErrorCode::GraphDisabled
        | GraphErrorCode::EpochMismatch
        | GraphErrorCode::TooManyAnchors
        | GraphErrorCode::TooManyTypes
        | GraphErrorCode::BatchTooLarge
        | GraphErrorCode::DepthExceeded
        | GraphErrorCode::PropertyTooLarge
        | GraphErrorCode::BatchBytesExceeded
        | GraphErrorCode::InvalidBudget
        | GraphErrorCode::TenantMoveHasEdges
        | GraphErrorCode::EdgesExist
        | GraphErrorCode::DeferredEndpointsRemain
        | GraphErrorCode::AllocatorExhausted => StatusCode::BAD_REQUEST,
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        extract::{Path, State},
        response::IntoResponse,
    };

    use super::{ApiError, AppState};
    use crate::{GaussError, GraphError, GraphErrorCode};

    #[tokio::test]
    async fn every_429_says_when_to_retry() {
        use axum::http::{StatusCode, header::RETRY_AFTER};
        let overloaded = super::security_headers(super::coded_error(
            StatusCode::TOO_MANY_REQUESTS,
            "server overloaded",
            "request.overloaded",
            true,
        ))
        .await;
        assert_eq!(overloaded.headers()[RETRY_AFTER], "1");
        let own = super::security_headers(
            (StatusCode::TOO_MANY_REQUESTS, [(RETRY_AFTER, "7")]).into_response(),
        )
        .await;
        assert_eq!(own.headers()[RETRY_AFTER], "7");
        let ok = super::security_headers(StatusCode::OK.into_response()).await;
        assert!(!ok.headers().contains_key(RETRY_AFTER));
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn health_reports_audit_unavailable_on_both_http_paths() {
        const TEST: &str = "api::tests::health_reports_audit_unavailable_on_both_http_paths";
        const CHILD: &str = "CHIRON_QUAL_HTTP_HEALTH_CHILD";
        if std::env::var_os(CHILD).is_none() {
            for boundary in [
                "audit.before_append",
                "audit.before_registry_prepare",
                "audit.before_rotate",
            ] {
                assert!(
                    std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", TEST, "--nocapture"])
                        .env(CHILD, "1")
                        .env("CHIRONDB_FAILPOINT", format!("error:{boundary}"))
                        .status()
                        .unwrap()
                        .success()
                );
            }
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let db = crate::Db::open(root.path()).unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(listener, super::router(db)).await.unwrap();
            });
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap();
            for path in ["/health", "/v1/health"] {
                assert_eq!(
                    client
                        .get(format!("{base}{path}"))
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    200
                );
            }
            // Authentication's mandatory audit fails before any data is served.
            assert_eq!(
                client
                    .get(format!("{base}/v1/collections"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                503
            );
            for path in ["/health", "/v1/health"] {
                let response = client.get(format!("{base}{path}")).send().await.unwrap();
                assert_eq!(response.status(), 503);
                assert_eq!(
                    response.json::<serde_json::Value>().await.unwrap()["status"],
                    "degraded"
                );
            }
            server.abort();
            let _ = server.await;
        });
    }

    #[test]
    fn resource_exhaustion_maps_to_http_507() {
        for error in [
            GaussError::ResourceExhausted("limit".into()),
            GaussError::SqlLimitExceeded("limit".into()),
        ] {
            let response = ApiError::from(error).into_response();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::INSUFFICIENT_STORAGE
            );
        }
    }

    #[tokio::test]
    async fn operator_budget_507_carries_its_code() {
        let error = GaussError::SqlLimitExceeded(format!(
            "{} 1024 bytes",
            chirondb_core::error::messages::SQL_OPERATOR_MEMORY_PREFIX
        ));
        let response = ApiError::from(error).into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INSUFFICIENT_STORAGE
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "error": "resource exhausted: SQL operator memory budget exceeds 1024 bytes",
                "code": "sql.resource_exhausted.operator_memory",
                "sqlstate": "53200",
                "retryable": false,
            })
        );
    }

    #[test]
    fn ml_recovery_errors_are_unavailable_over_chironql() {
        // Shares the logging callsite with the capture test; see capture_logs.
        crate::log_sanitize::tests::capture_logs(|| {
            for code in [
                "chironql.ml_recovery_required",
                "chironql.ml_commit_unknown",
                "chironql.ml_recovering",
                "chironql.ml_storage_unavailable",
                "chironql.ml_resource_exhausted",
            ] {
                let response = super::chironql_error_response(super::ChironQlError {
                    code: code.into(),
                    error: "ML recovery is required".into(),
                    query_id: "mapping-test".into(),
                    hint: None,
                    position: None,
                    affected_estimate: None,
                    trace: None,
                });
                assert_eq!(
                    response.status(),
                    axum::http::StatusCode::SERVICE_UNAVAILABLE
                );
            }
        });
    }

    #[test]
    fn logged_request_errors_escape_client_control_bytes() {
        let hostile = "bad\x1b[31mred\nFORGED log line\0";
        let logged = crate::log_sanitize::tests::capture_logs(|| {
            let response =
                ApiError::from(GaussError::InvalidRequest(hostile.into())).into_response();
            assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
            super::chironql_error_response(super::ChironQlError {
                code: "chironql.parse_error".into(),
                error: hostile.into(),
                query_id: "q\nforged".into(),
                hint: None,
                position: None,
                affected_estimate: None,
                trace: None,
            });
        });
        assert!(logged.contains("request failed"), "{logged}");
        assert!(logged.contains("chironql statement failed"), "{logged}");
        assert!(
            logged.contains("bad\\u{1b}[31mred\\nFORGED log line\\0"),
            "{logged}"
        );
        assert!(logged.contains("q\\nforged"), "{logged}");
        assert!(
            !logged.contains('\x1b') && !logged.contains('\0'),
            "{logged}"
        );
        assert!(
            !logged.contains("\nFORGED") && !logged.contains("\nforged"),
            "{logged}"
        );
    }

    #[test]
    fn data_directory_lock_maps_to_http_503() {
        let response = ApiError::from(GaussError::DataDirLocked {
            path: "/data/chirondb".into(),
            owner: None,
        })
        .into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn graph_errors_are_not_reported_as_internal_failures() {
        let response = ApiError::from(GaussError::from(GraphError::new(
            GraphErrorCode::GraphDisabled,
            "graph is disabled",
        )))
        .into_response();
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn transaction_status_handler_reports_expired_ids() {
        let root = tempfile::tempdir().unwrap();
        let state = AppState {
            db: chirondb_core::Db::open(root.path()).unwrap(),
            events: crate::events::EventHub::default(),
            ws_metrics_interval: std::time::Duration::from_secs(1),
            storage_policy: crate::security_paths::StoragePolicy::default(),
        };
        let transaction_id = uuid::Uuid::new_v4().to_string();
        let Ok(axum::Json(status)) =
            super::transaction_status(State(state), Path(transaction_id.clone())).await
        else {
            panic!("transaction status handler rejected a valid transaction ID");
        };
        assert_eq!(status.transaction_id.to_string(), transaction_id);
        assert_eq!(status.state, chirondb_core::TransactionState::Expired);
    }
}
