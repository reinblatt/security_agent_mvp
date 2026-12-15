//! Typed, permissioned host actions (REBUILD_SPEC §10).
//!
//! There is no shell anywhere in this crate. Every external program is invoked
//! as an explicit `argv` vector, and every action is gated by the agent's signed
//! policy bundle before it runs. Path-based actions reject symlink traversal.

pub mod diagnose;
pub mod fetch;
pub mod inventory;
pub mod patch;
pub mod service;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ActionError {
    #[error("path not allowed by policy")]
    PathDenied,
    #[error("path traverses a symlink")]
    SymlinkDenied,
    #[error("path is not a regular file")]
    NotAFile,
    #[error("file too large: {size} bytes (max {max})")]
    TooLarge { size: u64, max: u64 },
    #[error("unsafe token: {0}")]
    UnsafeToken(String),
    #[error("service not allowed by policy: {0}")]
    ServiceDenied(String),
    #[error("package manager not detected")]
    NoPackageManager,
    #[error("command failed: {program}: {message}")]
    Command { program: String, message: String },
    #[error("io error: {0}")]
    Io(String),
}

impl From<std::io::Error> for ActionError {
    fn from(e: std::io::Error) -> Self {
        ActionError::Io(e.to_string())
    }
}

/// A token that is safe to pass as a single non-option argument: no shell
/// metacharacters, no leading `-`, bounded length.
pub fn safe_argument(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:_@+-/".contains(&b))
}

pub mod upatch;
