use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header::AUTHORIZATION},
    middleware::Next,
    response::Response,
};
use subtle::ConstantTimeEq;
use tonic::{Request as GrpcRequest, Status, service::Interceptor};

pub(crate) mod denial;
pub(crate) mod session;
mod work;
use work::WorkLimiter;
pub use work::WorkPermit;

use crate::{
    Db,
    rbac::{
        Action, AuthorizationError, INSTALLATION_DENIED_MESSAGE, Permission, RbacConfig, authorize,
        authorize_installation,
    },
};

#[derive(Clone, Default)]
pub struct AuthConfig {
    keyring: Option<Arc<Keyring>>,
    rate_limiter: Option<RateLimiter>,
    rbac: Option<Arc<RbacConfig>>,
    work_limiter: WorkLimiter,
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthConfig")
            .field("enabled", &self.is_enabled())
            .field("rbac_enabled", &self.rbac.is_some())
            .field("rate_limit_enabled", &self.rate_limiter.is_some())
            .finish_non_exhaustive()
    }
}

impl AuthConfig {
    pub fn disabled() -> Self {
        Self {
            keyring: None,
            rate_limiter: None,
            rbac: None,
            work_limiter: WorkLimiter::default(),
        }
    }

    pub fn from_optional_key(api_key: Option<String>) -> Self {
        Self::from_key_sources(api_key, None)
    }

    pub fn from_key_sources(api_key: Option<String>, api_key_file: Option<PathBuf>) -> Self {
        let keys = parse_keys(api_key.as_deref());
        let keyring = (!keys.is_empty() || api_key_file.is_some()).then(|| {
            Arc::new(Keyring {
                static_keys: keys,
                file: api_key_file,
                observed: Mutex::new(session::ObservedCredentials::default()),
                file_cache: Mutex::new(None),
                #[cfg(test)]
                file_reads: std::sync::atomic::AtomicUsize::new(0),
            })
        });
        Self {
            keyring,
            rate_limiter: None,
            rbac: None,
            work_limiter: WorkLimiter::default(),
        }
    }

    /// Attach an RBAC config that enforces per-key roles and collection access.
    pub fn with_rbac(mut self, rbac: RbacConfig) -> Self {
        self.rbac = Some(Arc::new(rbac));
        self
    }

    pub fn with_validated_rbac(
        mut self,
        rbac: RbacConfig,
        require_ids: bool,
    ) -> Result<Self, String> {
        rbac.validate(require_ids)?;
        let accepted = self.accepted_keys();
        if accepted.is_empty() {
            return Err("RBAC requires an API key source".to_string());
        }
        for key in &accepted {
            if rbac.find_key(key).is_none() {
                return Err(
                    "API keyring contains a key without a matching RBAC principal".to_string(),
                );
            }
        }
        for entry in &rbac.keys {
            if !accepted.iter().any(|key| constant_time_eq(key, &entry.key)) {
                return Err(format!(
                    "RBAC principal {:?} has no matching key in the API keyring",
                    entry.id
                ));
            }
        }
        if !require_ids {
            for entry in &rbac.keys {
                if entry.id.is_none() {
                    tracing::warn!(
                        principal = %Permission::from_entry(entry).id,
                        "RBAC entry has no stable id; using a compatibility fingerprint"
                    );
                }
            }
        }
        self.rbac = Some(Arc::new(rbac));
        Ok(self)
    }

    /// Returns the `Permission` for the authenticated principal, or `None` if
    /// the key is not accepted.  When RBAC is disabled every accepted key gets
    /// unrestricted admin permission.
    pub fn permission_for(&self, candidate: Option<&str>) -> Option<Permission> {
        if !self.accepts(candidate) {
            return None;
        }
        match self.rbac.as_deref() {
            Some(rbac) => {
                let key = candidate?;
                rbac.find_key(key).map(Permission::from_entry)
            }
            None => Some(Permission::unrestricted_for(principal_key(candidate))),
        }
    }

    /// Returns the resolved `Permission` for `key`.  When RBAC is disabled or
    /// the key has no explicit RBAC entry, returns `Permission::unrestricted()`.
    /// This always succeeds (the key has already been authenticated upstream).
    pub fn permission_for_request(&self, key: Option<&str>) -> Option<Permission> {
        self.permission_for(key)
    }

    /// Returns `true` if `candidate` may perform `operation` on `collection`.
    ///
    /// When RBAC is disabled, all accepted keys are treated as unrestricted.
    pub fn check_access(
        &self,
        candidate: Option<&str>,
        operation: Action,
        collection: Option<&str>,
    ) -> bool {
        if !self.accepts(candidate) {
            return false;
        }
        self.permission_for(candidate)
            .is_some_and(|principal| authorize(&principal, operation, collection).is_ok())
    }

    pub fn has_rbac(&self) -> bool {
        self.rbac.is_some()
    }

    pub fn is_enabled(&self) -> bool {
        self.keyring.is_some()
    }

    pub fn with_rate_limit(mut self, requests_per_second: Option<u32>) -> Self {
        self.rate_limiter = requests_per_second
            .filter(|limit| *limit > 0)
            .map(RateLimiter::new);
        self
    }

    pub fn rate_limit_enabled(&self) -> bool {
        self.rate_limiter.is_some()
    }

    pub fn accepts(&self, candidate: Option<&str>) -> bool {
        let Some(keyring) = &self.keyring else {
            return true;
        };
        let Some(candidate) = candidate else {
            return false;
        };
        keyring.accepts(candidate)
    }

    pub fn allows_request(&self, candidate: Option<&str>) -> bool {
        let Some(principal) = self.permission_for(candidate) else {
            return false;
        };
        self.allows_principal_request(&principal)
    }

    pub fn allows_principal_request(&self, principal: &Permission) -> bool {
        let Some(rate_limiter) = &self.rate_limiter else {
            return true;
        };
        rate_limiter.allow(principal.rate_limit_key().to_string())
    }

    pub fn try_begin_work(&self, principal: &Permission) -> Option<WorkPermit> {
        self.work_limiter.try_acquire(principal.rate_limit_key())
    }

    /// Admission for one HTTP request envelope. It may borrow idle global
    /// slots beyond the per-principal quota, never the last free one, and a
    /// waiting principal holding fewer slots receives the next released slot.
    pub(crate) async fn begin_http_work(&self, principal: &Permission) -> Option<WorkPermit> {
        self.work_limiter
            .acquire_borrowing_with_reserve(principal.rate_limit_key())
            .await
    }

    /// Admission for one PostgreSQL wire query: HTTP's, with a short queue
    /// of PostgreSQL requests per tenant, because a waiting query keeps its
    /// whole message in the shared SQL pool.
    pub(crate) async fn begin_pg_work(&self, principal: &Permission) -> Option<WorkPermit> {
        self.work_limiter
            .acquire_borrowing_with_reserve_sql(principal.rate_limit_key())
            .await
    }

    /// Admission for one gRPC search; it keeps one slot free like HTTP.
    pub(crate) async fn begin_search_work(&self, principal: &Permission) -> Option<WorkPermit> {
        self.begin_http_work(principal).await
    }

    #[cfg(test)]
    pub(crate) fn with_work_limits(mut self, global: usize, tenant: usize) -> Self {
        self.work_limiter = WorkLimiter::for_test(global, tenant);
        self
    }

    fn accepted_keys(&self) -> Vec<Arc<str>> {
        let Some(keyring) = &self.keyring else {
            return Vec::new();
        };
        keyring.keys()
    }
}

#[derive(Debug)]
struct Keyring {
    static_keys: Vec<Arc<str>>,
    file: Option<PathBuf>,
    observed: Mutex<session::ObservedCredentials>,
    /// The last parsed key file, reused while its stamp proves it unchanged.
    file_cache: Mutex<Option<KeyFileCache>>,
    #[cfg(test)]
    file_reads: std::sync::atomic::AtomicUsize,
}

/// A key file's identity, size and change times. Equal stamps mean an equal
/// file, except for a same-size rewrite within one timestamp tick of the
/// recorded modification, which [`KeyFileCache::trusted`] excludes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyFileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl KeyFileStamp {
    fn of(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            inode: (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        }
    }
}

#[derive(Debug)]
struct KeyFileCache {
    stamp: KeyFileStamp,
    read_at: std::time::SystemTime,
    keys: Vec<Arc<str>>,
}

impl KeyFileCache {
    /// Coarsest file timestamp tick the cache must outlast (FAT: 2 s).
    const TICK: std::time::Duration = std::time::Duration::from_secs(2);
    /// Bounds staleness where file and process clocks disagree (network file systems).
    const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(1);

    /// Git's racy-clean rule: a stamp is proof only for a read taken at least
    /// one tick after the recorded modification, so any later write moves it.
    fn trusted(&self, stamp: &KeyFileStamp) -> bool {
        let now = std::time::SystemTime::now();
        self.stamp == *stamp
            && stamp.modified.is_some_and(|modified| {
                self.read_at
                    .duration_since(modified)
                    .is_ok_and(|age| age >= Self::TICK)
            })
            && now
                .duration_since(self.read_at)
                .is_ok_and(|age| age < Self::MAX_AGE)
    }
}

impl Keyring {
    fn accepts(&self, candidate: &str) -> bool {
        let mut accepted = false;
        for key in self.keys() {
            accepted |= constant_time_eq(&key, candidate);
        }
        accepted
    }

    fn keys(&self) -> Vec<Arc<str>> {
        // Serialize file reads/observations, but never hold this inventory lock
        // while waiting for an admitted publication or engine commit to drain.
        let stamp = self.stamp();
        let (keys, retiring) = {
            let mut observed = self
                .observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let keys = self.read_keys(&mut observed, stamp);
            let retiring = observed.observe(&keys);
            (keys, retiring)
        };
        for epoch in retiring {
            epoch.drain();
        }
        keys
    }

    fn bind(&self, candidate: &str) -> Option<Arc<session::CredentialEpoch>> {
        let stamp = self.stamp();
        let (binding, retiring) = {
            let mut observed = self
                .observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let keys = self.read_keys(&mut observed, stamp);
            let retiring = observed.observe(&keys);
            (observed.binding(candidate), retiring)
        };
        for epoch in retiring {
            epoch.drain();
        }
        binding.filter(|epoch| !epoch.is_closed())
    }

    /// The key file's stamp, taken before the inventory lock so concurrent
    /// requests do not serialize on the stat. A stamp older than the cached
    /// one only costs a re-read; any rewrite is still seen on this call.
    fn stamp(&self) -> Option<KeyFileStamp> {
        let path = self.file.as_ref()?;
        std::fs::metadata(path).ok().map(|m| KeyFileStamp::of(&m))
    }

    fn read_keys(
        &self,
        observed: &mut session::ObservedCredentials,
        stamp: Option<KeyFileStamp>,
    ) -> Vec<Arc<str>> {
        let mut keys = self.static_keys.clone();
        let Some(path) = &self.file else {
            return keys;
        };
        // [1] One stat (taken by the caller) replaces open, read and parse
        // while the file's stamp proves it unchanged.
        let mut cache = self
            .file_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let (Some(stamp), Some(cached)) = (&stamp, cache.as_ref())
            && cached.trusted(stamp)
        {
            observed.file_error = None;
            keys.extend(cached.keys.iter().cloned());
            return keys;
        }
        // [2] Otherwise read the file and remember it under the stamp taken
        // before the read: a change in between leaves the stamps unequal.
        #[cfg(test)]
        self.file_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let read_at = std::time::SystemTime::now();
        *cache = None;
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                observed.file_error = None;
                let parsed = parse_keys(Some(&raw));
                keys.extend(parsed.iter().cloned());
                *cache = stamp.map(|stamp| KeyFileCache {
                    stamp,
                    read_at,
                    keys: parsed,
                });
            }
            Err(error) => {
                if observed.file_error != Some(error.kind()) {
                    tracing::warn!(%error, path = %path.display(), "failed to read api key file");
                }
                observed.file_error = Some(error.kind());
            }
        }
        keys
    }
}

fn parse_keys(raw: Option<&str>) -> Vec<Arc<str>> {
    raw.into_iter()
        .flat_map(|raw| raw.split([',', '\n', '\r']))
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(Arc::<str>::from)
        .collect()
}

fn constant_time_eq(expected: &str, candidate: &str) -> bool {
    expected.as_bytes().ct_eq(candidate.as_bytes()).into()
}

pub type OperationType = Action;

fn canonical_http_path(path: &str) -> &str {
    path.strip_prefix("/v1")
        .filter(|p| p.starts_with('/'))
        .unwrap_or(path)
}

fn classify_http(method: &Method, path: &str) -> Option<Action> {
    let path = canonical_http_path(path);
    match (method, path) {
        (&Method::GET, "/metrics" | "/ws/events" | "/ws/metrics") => Some(Action::Admin),
        (&Method::GET, path)
            if path
                .strip_prefix("/transactions/")
                .is_some_and(|transaction_id| {
                    !transaction_id.is_empty() && !transaction_id.contains('/')
                }) =>
        {
            Some(Action::Read)
        }
        (&Method::POST, "/chironql" | "/chironql/parse" | "/sql") => Some(Action::Read),
        (&Method::GET, path) if ml_refresh_path(path) == Some("refresh-status") => {
            Some(Action::Read)
        }
        (&Method::PUT, path) if ml_refresh_path(path) == Some("refresh-policy") => {
            Some(Action::Write)
        }
        (&Method::GET, path)
            if ["/ml/jobs/", "/ml/views/"].iter().any(|prefix| {
                path.strip_prefix(prefix)
                    .is_some_and(|name| !name.is_empty() && !name.contains('/'))
            }) =>
        {
            Some(Action::Read)
        }
        (&Method::DELETE, path)
            if path
                .strip_prefix("/ml/views/")
                .is_some_and(|name| !name.is_empty() && !name.contains('/')) =>
        {
            Some(Action::Write)
        }

        (&Method::POST, "/sql/transactions") => Some(Action::Read),
        (&Method::POST, path)
            if sql_transaction_path(path).is_some_and(|(_, action)| action == "execute") =>
        {
            // The SQL handler classifies the statement AST and applies the
            // caller's write permission before touching private state.
            Some(Action::Read)
        }
        (&Method::POST, path)
            if sql_transaction_path(path).is_some_and(|(_, action)| action == "commit") =>
        {
            Some(Action::Write)
        }
        (&Method::DELETE, path)
            if sql_transaction_path(path).is_some_and(|(_, action)| action.is_empty()) =>
        {
            Some(Action::Read)
        }
        (method, path)
            if is_graph_http_path(path)
                && matches!(
                    *method,
                    Method::GET | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
                ) =>
        {
            // Graph roles and capabilities are deliberately checked by the
            // graph handler. Classifying these as a generic read keeps the
            // middleware's authentication/collection gate while preventing a
            // generic role rejection from bypassing the stable graph error
            // envelope or the stricter graph:write/admin/type grants.
            Some(Action::Read)
        }
        (&Method::POST, path) if path.starts_with("/admin/") => Some(Action::Admin),
        (_, "/mcp") => Some(Action::Read),
        (&Method::GET, "/collections") => Some(Action::Read),
        (&Method::POST, "/collections") => Some(Action::Admin),
        (&Method::DELETE, path) if is_collection_root(path) => Some(Action::Admin),
        (&Method::PUT, path) if has_collection_suffix(path, "/payload_schema") => {
            Some(Action::Admin)
        }
        (&Method::PUT, path) if has_collection_suffix(path, "/points") => Some(Action::Write),
        (&Method::GET, path) if has_collection_suffix(path, "/index_status") => Some(Action::Read),
        (&Method::POST, path)
            if [
                "/points/get",
                "/search",
                "/search/batch",
                "/search/stream",
                "/hybrid_search",
                "/text_hybrid_search",
                "/multi_search",
                "/recommend",
                "/rerank",
                "/count",
                "/scroll",
            ]
            .iter()
            .any(|suffix| has_collection_suffix(path, suffix)) =>
        {
            Some(Action::Read)
        }
        (&Method::POST, path)
            if [
                "/compact",
                "/calibrate",
                "/compact/stream",
                "/cold/tier",
                "/wal_archive/prune",
            ]
            .iter()
            .any(|suffix| has_collection_suffix(path, suffix)) =>
        {
            Some(Action::Admin)
        }
        (&Method::POST, path)
            if ["/points/payload", "/points/delete", "/points/delete/filter"]
                .iter()
                .any(|suffix| has_collection_suffix(path, suffix)) =>
        {
            Some(Action::Write)
        }
        _ => None,
    }
}

/// Admin routes that act on the whole installation or on every tenant's rows
/// in a shared collection. Creating a collection is the one admin route that
/// touches no existing rows, so a tenant admin keeps it.
fn is_installation_http_route(method: &Method, path: &str, operation: Action) -> bool {
    operation == Action::Admin
        && !(method == Method::POST && canonical_http_path(path) == "/collections")
}

fn sql_transaction_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/sql/transactions/")?;
    let (handle, action) = rest.split_once('/').unwrap_or((rest, ""));
    if handle.is_empty() || handle.contains('/') || action.contains('/') {
        return None;
    }
    Some((handle, action))
}

fn ml_refresh_path(path: &str) -> Option<&str> {
    let (name, suffix) = path.strip_prefix("/ml/views/")?.split_once('/')?;
    (!name.is_empty() && matches!(suffix, "refresh-policy" | "refresh-status")).then_some(suffix)
}

fn is_graph_http_path(path: &str) -> bool {
    path.strip_prefix("/collections/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(collection, rest)| {
            !collection.is_empty()
                && (rest == "graph"
                    || rest.starts_with("graph/")
                    || rest == "edges"
                    || rest.starts_with("edges/"))
        })
}

fn is_collection_root(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/collections/") else {
        return false;
    };
    !rest.is_empty() && !rest.contains('/')
}

fn has_collection_suffix(path: &str, suffix: &str) -> bool {
    path.strip_prefix("/collections/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(collection, rest)| !collection.is_empty() && format!("/{rest}") == suffix)
}

fn extract_collection_from_path(path: &str) -> Option<&str> {
    let path = canonical_http_path(path);
    let rest = path.strip_prefix("/collections/")?;
    let name = rest.split('/').next()?;
    if name.is_empty() { None } else { Some(name) }
}

pub async fn require_http_auth(
    State((auth, db)): State<(AuthConfig, Db)>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let key = extract_http_key(&headers);
    let request_id = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let Some(principal) = auth.permission_for(key) else {
        denial::record(&db, denial::Transport::Http).map_err(|_| audit_unavailable_response())?;
        let mut response = crate::api::coded_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "security.unauthenticated",
            false,
        );
        response.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Bearer"),
        );
        return Err(response);
    };
    // RBAC: check role and collection access when a config is present.
    let path = request.uri().path();
    let method = request.method();
    let Some(operation) = classify_http(method, path) else {
        return Err(crate::api::coded_error(
            StatusCode::FORBIDDEN,
            "route has no authorization policy",
            "security.forbidden",
            false,
        ));
    };
    let graph_route = is_graph_http_path(canonical_http_path(path));
    let mcp_route = canonical_http_path(path) == "/mcp";
    let collection = extract_collection_from_path(path).map(str::to_string);
    let audit_authenticated = || {
        audit_http(
            &db,
            "authentication",
            "http_authenticate",
            "success",
            collection.as_deref(),
            &principal.id,
            principal.tenant_id.as_deref(),
            request_id.as_deref(),
            None,
        )
    };
    // A load-shed request is audited by its one denial record, written after
    // the admission checks below; the record names the same principal and
    // route this authentication record would.
    let audit_shed = |operation: &str| {
        crate::dispatch::dispatch_shed_audit(&db, || {
            audit_http(
                &db,
                "resource",
                operation,
                "denied",
                collection.as_deref(),
                &principal.id,
                principal.tenant_id.as_deref(),
                request_id.as_deref(),
                Some("resource_exhausted"),
            )
        })
    };
    // Direct graph routes perform the complete graph-specific role,
    // capability and collection check in their handler. Doing the generic
    // collection/role check first would leak a different error envelope and,
    // more importantly, make a point role look like the graph authority.
    // Every admin route except collection creation acts on all tenants' rows
    // (or the whole installation), so it needs installation authority on top
    // of the admin role once tenant enforcement is on.
    let installation_route = is_installation_http_route(method, path, operation);
    let decision = if installation_route {
        let route = format!("{method} {}", canonical_http_path(path));
        authorize_installation(
            &principal,
            db.tenant_enforcement(),
            collection.as_deref(),
            &route,
        )
    } else if graph_route {
        Ok(())
    } else {
        authorize(&principal, operation, collection.as_deref())
    };
    if let Err(error) = decision {
        audit_authenticated()?;
        audit_http(
            &db,
            "authorization",
            "http_authorize",
            "denied",
            collection.as_deref(),
            &principal.id,
            principal.tenant_id.as_deref(),
            request_id.as_deref(),
            Some("permission_denied"),
        )?;
        let body = if error == AuthorizationError::InstallationAuthorityRequired {
            INSTALLATION_DENIED_MESSAGE
        } else {
            "forbidden"
        };
        return Err(crate::api::coded_error(
            StatusCode::FORBIDDEN,
            body,
            "security.forbidden",
            false,
        ));
    }
    // Attach the resolved permission to request extensions so handlers can read it.
    let (mut parts, body) = request.into_parts();
    parts.extensions.insert(principal.clone());
    let mut request = Request::from_parts(parts, body);

    if auth.allows_principal_request(&principal) {
        // MCP owns admission for each tool, including its blocking work. Taking
        // another permit for the HTTP envelope can exhaust a one-slot tenant.
        let _work_permit = if mcp_route {
            None
        } else {
            let Some(permit) = auth.begin_http_work(&principal).await else {
                metrics::counter!("gaussdb_work_limited_requests_total", "transport" => "http")
                    .increment(1);
                audit_shed("http_work_limit")?;
                tokio::time::sleep(crate::dispatch::SHED_RESPONSE_DELAY).await;
                return Err(crate::api::coded_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "server overloaded",
                    "request.overloaded",
                    true,
                ));
            };
            Some(Arc::new(permit))
        };
        audit_authenticated()?;
        if let Some(permit) = &_work_permit {
            request.extensions_mut().insert(Arc::clone(permit));
        }
        let response = next.run(request).await;
        if operation == Action::Read {
            let (outcome, error_code) = if response.status().is_success() {
                ("success", None)
            } else {
                ("failure", Some("request_failed"))
            };
            audit_http(
                &db,
                "access",
                "http_read",
                outcome,
                collection.as_deref(),
                &principal.id,
                principal.tenant_id.as_deref(),
                request_id.as_deref(),
                error_code,
            )?;
        }
        Ok(response)
    } else {
        metrics::counter!("gaussdb_rate_limited_requests_total", "transport" => "http")
            .increment(1);
        audit_shed("http_rate_limit")?;
        tokio::time::sleep(crate::dispatch::SHED_RESPONSE_DELAY).await;
        Err(crate::api::coded_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
            "request.rate_limited",
            true,
        ))
    }
}

fn audit_unavailable_response() -> Response {
    crate::api::coded_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "audit unavailable",
        "audit.unavailable",
        false,
    )
}

#[allow(clippy::result_large_err, clippy::too_many_arguments)]
fn audit_http(
    db: &Db,
    category: &str,
    operation: &str,
    outcome: &str,
    collection: Option<&str>,
    principal_id: &str,
    tenant_id: Option<&str>,
    request_id: Option<&str>,
    error_code: Option<&str>,
) -> Result<(), Response> {
    db.audit_access_event(
        category,
        operation,
        outcome,
        collection,
        principal_id,
        tenant_id,
        "http",
        request_id,
        error_code,
    )
    .map_err(|_| audit_unavailable_response())
}

#[derive(Clone, Debug)]
pub struct GrpcAuthInterceptor {
    auth: AuthConfig,
    db: Db,
}

impl GrpcAuthInterceptor {
    pub fn new(auth: AuthConfig, db: Db) -> Self {
        Self { auth, db }
    }
}

impl Interceptor for GrpcAuthInterceptor {
    fn call(&mut self, mut request: GrpcRequest<()>) -> Result<GrpcRequest<()>, Status> {
        if self.db.is_shutting_down() {
            return Err(Status::unavailable("server is shutting down"));
        }
        if let Some(authority) = self.db.identity_authority() {
            let work = std::sync::Arc::new(
                authority
                    .work_pool()
                    .try_acquire_owned()
                    .map_err(|_| Status::resource_exhausted("server overloaded"))?,
            );
            let token =
                crate::security_http::credential(&request.metadata().clone().into_headers())
                    .map_err(
                        |_| match denial::record(&self.db, denial::Transport::Grpc) {
                            Ok(()) => Status::unauthenticated("missing or invalid credential"),
                            Err(_) => Status::unavailable("audit unavailable"),
                        },
                    )?;
            authority.authenticate(&token).map_err(|error| {
                if matches!(error, crate::security::SecurityError::Unauthenticated)
                    && denial::record(&self.db, denial::Transport::Grpc).is_err()
                {
                    return Status::unavailable("audit unavailable");
                }
                crate::grpc_protected::authentication_error(error)
            })?;
            if request
                .extensions()
                .get::<crate::grpc_protected::ProtectedQuery>()
                .is_none()
            {
                return Err(Status::permission_denied(
                    "operation is unavailable on protected authority",
                ));
            }
            if [
                "x-tenant-id",
                "x-principal-id",
                "x-chirondb-tenant-id",
                "x-gaussdb-tenant-id",
            ]
            .iter()
            .any(|name| request.metadata().contains_key(*name))
            {
                return Err(Status::permission_denied(
                    "client identity overrides are forbidden",
                ));
            }
            request
                .extensions_mut()
                .insert(crate::grpc_protected::Caller { token, work });
            return Ok(request);
        }
        let key = extract_grpc_key(request.metadata());
        let Some(permission) = self.auth.permission_for(key) else {
            denial::record(&self.db, denial::Transport::Grpc)
                .map_err(|_| Status::unavailable("audit unavailable"))?;
            return Err(Status::unauthenticated("missing or invalid api key"));
        };
        let request_id = request
            .metadata()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        // A load-shed call is audited by its one denial record; authentication
        // is audited only once the call passed rate and work admission.
        let audit_shed = |operation: &str| {
            crate::dispatch::dispatch_shed_audit(&self.db, || {
                self.db.audit_access_event(
                    "resource",
                    operation,
                    "denied",
                    None,
                    &permission.id,
                    permission.tenant_id.as_deref(),
                    "grpc",
                    request_id.as_deref(),
                    Some("resource_exhausted"),
                )
            })
            .map_err(|_| Status::unavailable("audit unavailable"))
        };
        if !self.auth.allows_principal_request(&permission) {
            metrics::counter!("gaussdb_rate_limited_requests_total", "transport" => "grpc")
                .increment(1);
            audit_shed("grpc_rate_limit")?;
            return Err(Status::resource_exhausted("rate limit exceeded"));
        }
        let admission = request
            .extensions()
            .get::<crate::grpc_admission::SearchAdmission>()
            .cloned();
        let work_permit = if admission.is_some() {
            None
        } else {
            let Some(work_permit) = self.auth.try_begin_work(&permission) else {
                metrics::counter!("gaussdb_work_limited_requests_total", "transport" => "grpc")
                    .increment(1);
                audit_shed("grpc_work_limit")?;
                return Err(Status::resource_exhausted("server overloaded"));
            };
            Some(Arc::new(work_permit))
        };
        if let Some(audit) = request.extensions().get::<crate::grpc_audit::SearchAudit>() {
            audit.authenticate(
                &self.db,
                &crate::audit::AuditContext {
                    principal_id: permission.id.clone(),
                    tenant_id: permission.tenant_id.clone(),
                    transport: "grpc".to_string(),
                    request_id: request_id.clone(),
                },
            )?;
        } else {
            self.db
                .audit_access_event(
                    "authentication",
                    "grpc_authenticate",
                    "success",
                    None,
                    &permission.id,
                    permission.tenant_id.as_deref(),
                    "grpc",
                    request_id.as_deref(),
                    None,
                )
                .map_err(|_| Status::unavailable("audit unavailable"))?;
        }
        if let Some(admission) = admission {
            admission.register(
                self.auth.clone(),
                self.db.clone(),
                permission.clone(),
                request_id,
            )?;
        }
        // The resolved principal travels with the request so a handler can
        // build a tenant scope from it. Without this the gRPC path would have
        // no identity to scope by and would be unable to serve a
        // tenant-enforcing deployment at all.
        request.extensions_mut().insert(permission);
        if let Some(work_permit) = work_permit {
            request.extensions_mut().insert(work_permit);
        }
        Ok(request)
    }
}

/// gRPC server reflection describes the entire API surface, so it is limited
/// to admin principals. Authentication, audit, rate and work limits are the
/// ordinary [`GrpcAuthInterceptor`] ones; with auth disabled every caller is
/// the unrestricted local admin and reflection keeps working for tooling.
#[derive(Clone, Debug)]
pub struct GrpcReflectionInterceptor {
    inner: GrpcAuthInterceptor,
}

impl GrpcReflectionInterceptor {
    pub fn new(inner: GrpcAuthInterceptor) -> Self {
        Self { inner }
    }
}

impl Interceptor for GrpcReflectionInterceptor {
    fn call(&mut self, request: GrpcRequest<()>) -> Result<GrpcRequest<()>, Status> {
        let request = self.inner.call(request)?;
        match request.extensions().get::<Permission>() {
            Some(principal) if principal.allows_admin() => Ok(request),
            _ => Err(Status::permission_denied(
                "gRPC server reflection requires an admin principal",
            )),
        }
    }
}

#[derive(Clone, Debug)]
struct RateLimiter {
    limit: u32,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

#[derive(Clone, Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn allow(&self, principal: String) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().expect("rate limiter mutex poisoned");
        let bucket = buckets.entry(principal).or_insert(Bucket {
            tokens: self.limit as f64,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.limit as f64).min(self.limit as f64);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn extract_http_key(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-chirondb-api-key")
        .and_then(|value| value.to_str().ok())
        .or_else(|| {
            headers
                .get("x-gaussdb-api-key")
                .and_then(|value| value.to_str().ok())
        })
        .or_else(|| {
            bearer_value(
                headers
                    .get(AUTHORIZATION)
                    .and_then(|value| value.to_str().ok()),
            )
        })
}

fn extract_grpc_key(metadata: &tonic::metadata::MetadataMap) -> Option<&str> {
    metadata
        .get("x-chirondb-api-key")
        .and_then(|value| value.to_str().ok())
        .or_else(|| {
            metadata
                .get("x-gaussdb-api-key")
                .and_then(|value| value.to_str().ok())
        })
        .or_else(|| {
            bearer_value(
                metadata
                    .get("authorization")
                    .and_then(|value| value.to_str().ok()),
            )
        })
}

fn bearer_value(value: Option<&str>) -> Option<&str> {
    value
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty())
}

fn principal_key(key: Option<&str>) -> String {
    key.map_or_else(|| "anonymous".to_string(), crate::rbac::legacy_principal_id)
}

#[cfg(test)]
mod shed_tests;

#[cfg(test)]
mod tests {
    use super::{
        AuthConfig, GrpcAuthInterceptor, OperationType, classify_http,
        extract_collection_from_path, extract_http_key,
    };
    use crate::rbac::{ApiKeyEntry, Permission, RbacConfig, Role};
    use axum::http::{HeaderMap, HeaderValue};
    use tonic::{Code, Request, service::Interceptor};

    #[test]
    fn legacy_principal_and_debug_redact_credentials_but_preserve_explicit_ids() {
        let key = format!("synthetic-{}", uuid::Uuid::new_v4());
        let auth = AuthConfig::from_optional_key(Some(key.clone()));
        let principal = auth.permission_for(Some(&key)).unwrap();
        assert_eq!(principal.id, crate::rbac::legacy_principal_id(&key));
        assert!(!principal.id.contains(&key));
        assert!(!format!("{auth:?}").contains(&key));
        let auth = auth.with_rbac(RbacConfig {
            keys: vec![ApiKeyEntry {
                id: Some("stable-admin".into()),
                key: key.clone(),
                tenant_id: None,
                role: Role::Admin,
                allowed_collections: vec![],
                max_collections: None,
                capabilities: vec![],
            }],
        });
        assert_eq!(auth.permission_for(Some(&key)).unwrap().id, "stable-admin");
        assert!(!format!("{auth:?}").contains(&key));
    }

    #[test]
    fn chirondb_api_key_header_precedes_legacy_header() {
        let mut headers = HeaderMap::new();
        headers.insert("x-gaussdb-api-key", HeaderValue::from_static("legacy"));
        headers.insert("x-chirondb-api-key", HeaderValue::from_static("primary"));
        assert_eq!(extract_http_key(&headers), Some("primary"));
        headers.remove("x-chirondb-api-key");
        assert_eq!(extract_http_key(&headers), Some("legacy"));
    }

    #[test]
    fn accepts_anything_when_disabled() {
        assert!(AuthConfig::disabled().accepts(None));
    }

    #[test]
    fn grpc_rejects_new_work_during_shutdown() {
        let temp = tempfile::TempDir::new().unwrap();
        let db = crate::Db::open(temp.path()).unwrap();
        db.begin_shutdown();
        let mut interceptor = GrpcAuthInterceptor::new(AuthConfig::disabled(), db);

        let error = interceptor.call(Request::new(())).unwrap_err();

        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(error.message(), "server is shutting down");
    }

    #[test]
    fn validates_configured_key() {
        let auth = AuthConfig::from_optional_key(Some("secret".to_string()));
        assert!(auth.accepts(Some("secret")));
        assert!(!auth.accepts(Some("other")));
        assert!(!auth.accepts(None));
    }

    #[test]
    fn accepts_multiple_configured_keys() {
        let auth = AuthConfig::from_optional_key(Some("old,new\nbackup".to_string()));
        assert!(auth.accepts(Some("old")));
        assert!(auth.accepts(Some("new")));
        assert!(auth.accepts(Some("backup")));
        assert!(!auth.accepts(Some("other")));
    }

    #[test]
    fn reloads_keys_from_file() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("keys.txt");
        std::fs::write(&path, "old\n").unwrap();
        let auth = AuthConfig::from_key_sources(None, Some(path.clone()));
        assert!(auth.accepts(Some("old")));
        assert!(!auth.accepts(Some("new")));

        std::fs::write(&path, "new\n").unwrap();
        assert!(!auth.accepts(Some("old")));
        assert!(auth.accepts(Some("new")));
    }

    #[test]
    fn key_file_is_reread_only_when_its_stamp_changes_and_revocation_stays_immediate() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("keys.txt");
        std::fs::write(&path, "old-key\n").unwrap();
        let reads = |auth: &AuthConfig| {
            auth.keyring
                .as_ref()
                .unwrap()
                .file_reads
                .load(std::sync::atomic::Ordering::Relaxed)
        };

        // A file modified just now is re-read on every call: its stamp cannot
        // prove that a same-length rewrite in the same timestamp tick is absent.
        let auth = AuthConfig::from_key_sources(None, Some(path.clone()));
        assert!(auth.accepts(Some("old-key")));
        assert!(auth.accepts(Some("old-key")));
        assert_eq!(reads(&auth), 2);

        // An older file whose stamp is unchanged is served from the cache.
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let auth = AuthConfig::from_key_sources(None, Some(path.clone()));
        assert!(auth.accepts(Some("old-key")));
        assert!(auth.accepts(Some("old-key")));
        assert!(!auth.accepts(Some("new-key")));
        assert_eq!(reads(&auth), 1);

        // A same-length in-place rewrite revokes the old key on the next call;
        // the rewritten file is fresh again, so both calls re-read it.
        std::fs::write(&path, "new-key\n").unwrap();
        assert!(!auth.accepts(Some("old-key")));
        assert!(auth.accepts(Some("new-key")));
        assert_eq!(reads(&auth), 3);
    }

    #[test]
    fn unchanged_keys_are_observed_without_rehashing_and_revocation_still_closes() {
        use std::sync::Arc;
        let (old, new): (Arc<str>, Arc<str>) = ("old-key".into(), "new-key".into());
        let mut observed = super::session::ObservedCredentials::default();
        assert!(observed.observe(std::slice::from_ref(&old)).is_empty());
        let epoch = observed.binding("old-key").unwrap();
        assert!(observed.observe(std::slice::from_ref(&old)).is_empty());
        assert_eq!(observed.full_observations, 1);

        // A changed set closes the removed key and returns its barrier until
        // it drains; every observer sees it, so none takes the fast path.
        let retiring = observed.observe(std::slice::from_ref(&new));
        assert!(epoch.is_closed() && retiring.len() == 1);
        assert_eq!(observed.observe(std::slice::from_ref(&new)).len(), 1);
        assert_eq!(observed.full_observations, 3);
        epoch.drain();
        assert!(observed.observe(std::slice::from_ref(&new)).is_empty());
        assert_eq!(observed.full_observations, 3);
        assert!(observed.binding("old-key").is_none());
    }

    #[test]
    fn rate_limit_is_per_principal() {
        let auth = AuthConfig::disabled().with_rate_limit(Some(1));
        assert!(auth.allows_request(Some("alpha")));
        assert!(!auth.allows_request(Some("alpha")));
        assert!(auth.allows_request(Some("beta")));
    }

    #[test]
    fn multiple_keys_for_one_tenant_share_rate_limit() {
        let rbac = RbacConfig {
            keys: ["key-a", "key-b"]
                .into_iter()
                .enumerate()
                .map(|(index, key)| ApiKeyEntry {
                    id: Some(format!("principal-{index}")),
                    key: key.to_string(),
                    tenant_id: Some("tenant-a".to_string()),
                    role: Role::ReadOnly,
                    allowed_collections: Vec::new(),
                    max_collections: None,
                    capabilities: Vec::new(),
                })
                .collect(),
        };
        let auth = AuthConfig::from_optional_key(Some("key-a,key-b".to_string()))
            .with_rbac(rbac)
            .with_rate_limit(Some(1));
        let first = auth.permission_for(Some("key-a")).unwrap();
        let second = auth.permission_for(Some("key-b")).unwrap();
        assert!(auth.allows_principal_request(&first));
        assert!(!auth.allows_principal_request(&second));
    }

    #[test]
    fn multiple_keys_for_one_tenant_share_execution_admission() {
        let mut first = Permission::unrestricted_for("principal-a".to_string());
        first.tenant_id = Some("tenant-a".to_string());
        let mut second = Permission::unrestricted_for("principal-b".to_string());
        second.tenant_id = Some("tenant-a".to_string());
        let mut other = Permission::unrestricted_for("principal-c".to_string());
        other.tenant_id = Some("tenant-b".to_string());
        let auth = AuthConfig::disabled();
        let mut held = Vec::new();
        while let Some(permit) = auth.try_begin_work(&first) {
            held.push(permit);
        }
        assert!(!held.is_empty());
        assert!(auth.try_begin_work(&second).is_none());
        assert!(auth.try_begin_work(&other).is_some());
    }

    #[tokio::test]
    async fn http_request_path_uses_idle_global_capacity_for_a_single_principal() {
        use std::time::Duration;
        // One principal, global 4, per-principal quota 1, nobody else present.
        let auth = AuthConfig::disabled().with_work_limits(4, 1);
        let principal = Permission::unrestricted_for("solo".to_string());
        let first = auth.begin_http_work(&principal).await.unwrap();
        // A zero timeout polls the acquire exactly once: admitted now or not.
        let second = tokio::time::timeout(Duration::ZERO, auth.begin_http_work(&principal))
            .await
            .ok()
            .flatten();
        assert!(
            second.is_some(),
            "second concurrent HTTP request must use idle global capacity"
        );
        drop((first, second));
    }

    #[tokio::test]
    async fn http_borrowing_leaves_headroom_for_another_tenants_strict_request() {
        use std::time::Duration;
        let auth = AuthConfig::disabled().with_work_limits(4, 1);
        let a = Permission::unrestricted_for("a".to_string());
        let b = Permission::unrestricted_for("b".to_string());
        let mut held = Vec::new();
        while let Ok(Some(permit)) =
            tokio::time::timeout(Duration::ZERO, auth.begin_http_work(&a)).await
        {
            held.push(permit);
        }
        assert_eq!(
            held.len(),
            3,
            "HTTP borrowing must never take the last slot"
        );
        assert!(
            auth.try_begin_work(&b).is_some(),
            "another tenant's strict request must be admitted immediately"
        );
    }

    #[tokio::test]
    async fn grpc_search_leaves_a_slot_for_another_tenants_strict_request() {
        use std::time::Duration;
        // 4 cores: 5 slots.
        let auth = AuthConfig::disabled().with_work_limits(5, 1);
        let a = Permission::unrestricted_for("a".to_string());
        let b = Permission::unrestricted_for("b".to_string());
        let mut held = Vec::new();
        while let Ok(Some(permit)) =
            tokio::time::timeout(Duration::ZERO, auth.begin_search_work(&a)).await
        {
            held.push(permit);
        }
        assert_eq!(held.len(), 4, "gRPC Search must never take the last slot");
        assert!(
            auth.try_begin_work(&b).is_some(),
            "another tenant's strict request must be admitted immediately"
        );
    }

    fn rbac_config_with_two_keys() -> RbacConfig {
        RbacConfig {
            keys: vec![
                ApiKeyEntry {
                    id: Some("admin".to_string()),
                    key: "admin-key".to_string(),
                    tenant_id: Some("ops".to_string()),
                    role: Role::Admin,
                    allowed_collections: vec![],
                    max_collections: None,
                    capabilities: Vec::new(),
                },
                ApiKeyEntry {
                    id: Some("reader".to_string()),
                    key: "reader-key".to_string(),
                    tenant_id: None,
                    role: Role::ReadOnly,
                    allowed_collections: vec!["public".to_string()],
                    max_collections: None,
                    capabilities: Vec::new(),
                },
                ApiKeyEntry {
                    id: Some("writer".to_string()),
                    key: "writer-key".to_string(),
                    tenant_id: None,
                    role: Role::ReadWrite,
                    allowed_collections: vec![],
                    max_collections: None,
                    capabilities: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn rbac_admin_key_passes_all_operations() {
        let auth =
            AuthConfig::from_optional_key(Some("admin-key,reader-key,writer-key".to_string()))
                .with_rbac(rbac_config_with_two_keys());

        // Admin can do everything.
        assert!(auth.check_access(Some("admin-key"), OperationType::Admin, None));
        assert!(auth.check_access(Some("admin-key"), OperationType::Write, Some("any-col")));
        assert!(auth.check_access(Some("admin-key"), OperationType::Read, Some("any-col")));
    }

    #[test]
    fn rbac_read_only_key_denied_write_and_admin() {
        let auth =
            AuthConfig::from_optional_key(Some("admin-key,reader-key,writer-key".to_string()))
                .with_rbac(rbac_config_with_two_keys());

        assert!(!auth.check_access(Some("reader-key"), OperationType::Write, Some("public")));
        assert!(!auth.check_access(Some("reader-key"), OperationType::Admin, None));
        // Read on allowed collection succeeds.
        assert!(auth.check_access(Some("reader-key"), OperationType::Read, Some("public")));
        // Read on non-listed collection fails.
        assert!(!auth.check_access(Some("reader-key"), OperationType::Read, Some("private")));
    }

    #[test]
    fn rbac_write_key_allowed_write_denied_admin() {
        let auth =
            AuthConfig::from_optional_key(Some("admin-key,reader-key,writer-key".to_string()))
                .with_rbac(rbac_config_with_two_keys());

        assert!(auth.check_access(Some("writer-key"), OperationType::Write, Some("any-col")));
        assert!(auth.check_access(Some("writer-key"), OperationType::Read, Some("any-col")));
        assert!(!auth.check_access(Some("writer-key"), OperationType::Admin, None));
    }

    #[test]
    fn rbac_unknown_key_is_rejected() {
        let auth = AuthConfig::from_optional_key(Some("admin-key".to_string()))
            .with_rbac(rbac_config_with_two_keys());
        assert!(!auth.check_access(Some("unknown"), OperationType::Read, None));
    }

    #[test]
    fn permission_is_restricted_when_allowlist_is_non_empty() {
        let entry = ApiKeyEntry {
            id: Some("restricted".to_string()),
            key: "k".to_string(),
            tenant_id: None,
            role: Role::ReadOnly,
            allowed_collections: vec!["col".to_string()],
            max_collections: None,
            capabilities: Vec::new(),
        };
        let perm = Permission::from_entry(&entry);
        assert!(perm.is_restricted());
    }

    #[test]
    fn permission_is_unrestricted_when_allowlist_is_empty() {
        let entry = ApiKeyEntry {
            id: Some("unrestricted".to_string()),
            key: "k".to_string(),
            tenant_id: None,
            role: Role::ReadWrite,
            allowed_collections: vec![],
            max_collections: None,
            capabilities: Vec::new(),
        };
        let perm = Permission::from_entry(&entry);
        assert!(!perm.is_restricted());
    }

    #[test]
    fn operation_type_classification() {
        use axum::http::Method;
        let routes = [
            (Method::GET, "/collections", OperationType::Read),
            (
                Method::GET,
                "/transactions/550e8400-e29b-41d4-a716-446655440000",
                OperationType::Read,
            ),
            (Method::POST, "/sql", OperationType::Read),
            (Method::GET, "/ml/jobs/job-123", OperationType::Read),
            (Method::GET, "/ml/views/forecast", OperationType::Read),
            (
                Method::GET,
                "/ml/views/forecast/refresh-status",
                OperationType::Read,
            ),
            (
                Method::PUT,
                "/ml/views/forecast/refresh-policy",
                OperationType::Write,
            ),
            (Method::DELETE, "/ml/views/forecast", OperationType::Write),
            (Method::POST, "/collections", OperationType::Admin),
            (Method::PUT, "/collections/col/points", OperationType::Write),
            (Method::POST, "/collections/col/search", OperationType::Read),
            (
                Method::POST,
                "/collections/col/search/batch",
                OperationType::Read,
            ),
            (
                Method::POST,
                "/collections/col/hybrid_search",
                OperationType::Read,
            ),
            (
                Method::POST,
                "/collections/col/multi_search",
                OperationType::Read,
            ),
            (
                Method::POST,
                "/collections/col/recommend",
                OperationType::Read,
            ),
            (Method::POST, "/collections/col/rerank", OperationType::Read),
            (Method::POST, "/collections/col/count", OperationType::Read),
            (Method::POST, "/collections/col/scroll", OperationType::Read),
            (Method::PUT, "/collections/col/graph", OperationType::Read),
            (
                Method::DELETE,
                "/collections/col/graph",
                OperationType::Read,
            ),
            (
                Method::GET,
                "/collections/col/graph/types",
                OperationType::Read,
            ),
            (
                Method::PUT,
                "/collections/col/graph/types/knows",
                OperationType::Read,
            ),
            (
                Method::POST,
                "/collections/col/graph/traverse",
                OperationType::Read,
            ),
            (Method::POST, "/collections/col/edges", OperationType::Read),
            (
                Method::PATCH,
                "/collections/col/edges/opaque-token",
                OperationType::Read,
            ),
            (
                Method::DELETE,
                "/collections/col/edges/opaque-token",
                OperationType::Read,
            ),
            (
                Method::POST,
                "/collections/col/compact",
                OperationType::Admin,
            ),
            (Method::POST, "/admin/snapshot", OperationType::Admin),
            (Method::POST, "/admin/restore", OperationType::Admin),
        ];
        for (method, path, expected) in routes {
            assert_eq!(
                classify_http(&method, path),
                Some(expected),
                "{method} {path}"
            );
            assert_eq!(
                classify_http(&method, &format!("/v1{path}")),
                Some(expected),
                "{method} /v1{path}"
            );
        }
        assert_eq!(
            classify_http(&Method::GET, "/collections"),
            Some(OperationType::Read)
        );
        assert_eq!(
            classify_http(&Method::PUT, "/collections/col/points"),
            Some(OperationType::Write)
        );
        assert_eq!(
            classify_http(&Method::POST, "/collections/col/search"),
            Some(OperationType::Read)
        );
        assert_eq!(
            classify_http(&Method::POST, "/collections/col/compact"),
            Some(OperationType::Admin)
        );
        assert_eq!(
            classify_http(&Method::POST, "/admin/snapshot"),
            Some(OperationType::Admin)
        );
        assert_eq!(
            classify_http(&Method::POST, "/collections/col/rerank"),
            Some(OperationType::Read)
        );
        assert_eq!(
            classify_http(&Method::POST, "/v1/collections/col/search"),
            Some(OperationType::Read)
        );
        assert_eq!(
            extract_collection_from_path("/v1/collections/col/search"),
            Some("col")
        );
        assert_eq!(
            classify_http(&Method::POST, "/collections/col/unknown"),
            None
        );
    }
}
