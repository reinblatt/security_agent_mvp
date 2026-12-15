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
//! * [`nvd`] — offline NVD seed and patch-catalog loading/validation.
//!
//! The HTTP server, persistence, signer calls and console are wired in later
//! phases; keeping this logic pure makes it exhaustively unit-testable.

pub mod jobs;
pub mod mcp;
pub mod nvd;
pub mod rbac;
pub mod service;
pub mod vuln;

pub use jobs::{Job, JobError, JobState, Transition};
pub use mcp::{McpError, ToolRequest, ToolSpec};
pub use nvd::{NvdSeed, PatchCatalog, SeedError};
pub use rbac::{Permission, Rbac, RbacError};
pub use service::{ApiError, ApiService, JobRecord, ProposeRequest, ProposeResponse};
