// Re-export everything from core so internal modules can use `use crate::Db`, `use crate::model::X` unchanged
pub use chirondb_core::*;

// Server modules
pub mod api;
pub mod auth;
pub mod branding;
pub mod chironql_credentials;
pub mod chironql_exec;
pub mod chironql_ml;
pub(crate) mod chironql_output;
pub mod chironql_parser;
pub(crate) mod chironql_protected;
pub mod chironql_repl;
pub mod cli;
pub mod cluster;
pub mod dispatch;
pub mod events;
pub mod grpc;
mod grpc_admission;
mod grpc_audit;
pub(crate) mod grpc_protected;
pub(crate) mod log_sanitize;
pub mod ml_runtime;
pub mod pg_catalog;
pub mod pgvector_exec;
pub mod pgvector_parser;
pub mod placement;
pub mod raft;
pub mod raft_grpc;
pub mod rbac;
mod request_cancel;
mod request_id;
mod response_output;
mod security_http;
pub mod security_paths;
mod sql_security;
pub mod startup_gate;
pub mod tls;
pub mod wire;
pub mod wire_postgres;

pub const MAX_UPSERT_POINTS_PER_REQUEST: usize = 10_000;

// Additional re-exports that were in the old lib.rs
pub use model::{
    CollectionConfig, CountResponse, DeleteByFilterRequest, DeleteByFilterResponse,
    GetPointsRequest, GetPointsResponse, HybridFusion, HybridSearchRequest, MultiSearchRequest,
    MultiSearchResponse, PayloadType, Point, PruneWalArchiveRequest, RecommendRequest,
    RerankRequest, ScoreBoost, ScrollResponse, SearchHit, SearchRequest, SearchResponse,
    SetPayloadRequest, SparseVector, UpdatePayloadSchemaRequest, WalArchivePruneResponse,
};

pub mod mcp;
