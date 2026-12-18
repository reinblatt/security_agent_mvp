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
    #[error("denied by policy: {0}")]
    PolicyDenied(String),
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
/// metacharacters, no leading `-`, bounded length. Generic fallback only —
/// prefer the context-specific validators below.
pub fn safe_argument(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:_@+-/".contains(&b))
}

/// Package names (apt/dnf): no `/`, no whitespace, bounded length. Allows the
/// epoch/arch punctuation real package names carry (`+`, `:`, `.`, `_`, `-`).
pub fn safe_package_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:_+-".contains(&b))
}

/// systemd unit names: stricter than [`safe_argument`] — no `/` or `@`
/// surprises beyond the template-instance `@` and `.service` suffixes that are
/// still bounded by the signed policy allowlist.
pub fn safe_service_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".@_-:".contains(&b))
}

/// Snapshot IDs are agent-generated (`<pid-hex>-<nanos-hex>`); restrict to
/// that shape so a signed `rollback_patch` param can never traverse.
pub fn safe_snapshot_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// CVE identifiers as validated at acceptance (`CVE-YYYY-N...`).
pub fn safe_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let mut parts = rest.splitn(2, '-');
    let year = parts.next().unwrap_or("");
    let number = parts.next().unwrap_or("");
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

pub mod upatch;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_validators() {
        assert!(safe_package_name("openssl"));
        assert!(safe_package_name("libfoo:amd64"));
        assert!(!safe_package_name("bad/pkg"));
        assert!(!safe_package_name("-rf"));

        assert!(safe_service_name("nginx.service"));
        assert!(safe_service_name("getty@tty1.service"));
        assert!(!safe_service_name("bad name"));
        assert!(!safe_service_name("a/b"));

        assert!(safe_snapshot_id("1a2b-ff00"));
        assert!(!safe_snapshot_id("../x"));
        assert!(!safe_snapshot_id("with.dots"));
        assert!(!safe_snapshot_id(""));

        assert!(safe_cve_id("CVE-2024-12345"));
        assert!(!safe_cve_id("CVE-24-1"));
        assert!(!safe_cve_id("CVE-2024-"));
        assert!(!safe_cve_id("GHSA-xxxx"));
    }
}
