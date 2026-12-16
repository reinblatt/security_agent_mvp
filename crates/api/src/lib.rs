//! Safe Endpoint Agent - control-plane API domain logic (Phase 4/6/8).
//!
//! This crate holds the security-relevant, I/O-free parts of the human/AI-facing
//! control plane:
//!
//! * [`jobs`] — the §9.5 job state machine;
//! * [`rbac`] — per-tool/per-env permissions with the "AI can never approve"
//!   invariant;
//! * [`mcp`] — the typed MCP tool registry and request shaping;
//! * [`vuln`] — CVE matching and patch-catalog selection;
//! * [`nvd`] — offline NVD seed and patch-catalog loading/validation;
//! * [`http`] — the axum HTTP surface (MCP tools, console view, approvals).
//!
//! Persistence remains in-memory in the lab; the security-relevant domain
//! logic stays I/O-free and exhaustively unit-testable.

pub mod http;
pub mod jobs;
pub mod mcp;
pub mod nvd;
pub mod rbac;
pub mod service;
pub mod vuln;

pub use http::{ApiState, ErrorResponse, HttpError};
pub use jobs::{Job, JobError, JobState, Transition};
pub use mcp::{McpError, ToolRequest, ToolSpec};
pub use nvd::{NvdSeed, PatchCatalog, SeedError};
pub use rbac::{Permission, Rbac, RbacError};

// Types used by HTTP callers to configure grants.
pub use rbac::Grant;
pub use service::{ApiError, ApiService, JobRecord, ProposeRequest, ProposeResponse};
