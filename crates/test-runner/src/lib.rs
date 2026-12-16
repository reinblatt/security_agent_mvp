//! Lab acceptance suite for the Safe Endpoint Agent.
//!
//! The actual scenarios live in `tests/acceptance.rs`, mirroring
//! `REBUILD_SPEC.md` §15 for everything verifiable without the Docker lab.
//! Lab/TLS/TUF/VM tests are tracked in `docs/STATUS.md`.

/// Whether the `openssl` CLI and a POSIX shell are available. Integration
/// tests that generate certificates with `openssl` skip themselves when this
/// is false (e.g. native Windows CI), instead of failing on a missing tool.
pub fn openssl_available() -> bool {
    let openssl = std::process::Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let sh = std::process::Command::new("sh")
        .arg("-c")
        .arg("true")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    openssl && sh
}
