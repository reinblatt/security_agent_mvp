---
name: phase-0-planner
description: Phase 0 plan for Safe Endpoint Agent rebuild
---

# Phase 0 Plan

## Objective
Initialize workspace with CI, basic repo structure, and lab compose skeleton so subsequent phases can build.

## Crates to create (empty)
- `Cargo.toml` (workspace root)
- `crates/proto/Cargo.toml` - envelope, JobBody, signature verification traits
- `crates/crypto/Cargo.toml` - signer/verifier traits, hybrid sign/verify impls
- `crates/trust/Cargo.toml` - TUF-style metadata structs, approver set
- `crates/agent/Cargo.toml` - agent transport and endpoint binary
- `crates/agent-actions/Cargo.toml` - action definitions (enums, not implementations)
- `crates/ingest/Cargo.toml` - mTLS server types
- `crates/api/Cargo.toml` - axum service types
- `crates/signer/Cargo.toml` - signer orchestration types
- `crates/pki/Cargo.toml` - CA tooling types
- `crates/keyctl/Cargo.toml` - offline ceremony types
- `crates/test-runner/Cargo.toml` - acceptance test runner

## Files to create (empty)
- `docs/THREAT_MODEL.md` - copy §3 into this
- `docs/DECISIONS.md` - start as empty, fill per phase
- `.github/workflows/ci.yml` - run fmt/clippy/test/deny/audit
- `lab/compose.yml` - skeleton with services defined in §14

## Acceptance tests for Phase 0
None (tests exist in §15 but require crates to be implemented). Phase 0 just ensures:
- CI runs without errors on empty crates
- `cargo fmt --check` passes (empty is trivial)
- `cargo clippy -D warnings` passes
- Lab compose skeleton is valid YAML

## Open questions / decisions
- Rust edition (default 2021 OK?)
- Workspace members in Cargo.toml order
- CI runner (GitHub Actions defaults OK?)
- Initial .opencode config for tooling (`permission: { edit: "deny" }`)

## Risk assessment
None yet - fresh workspace. Main risk is forgetting to configure CI properly so later phases fail fast.

---

Ready for your OK to proceed with Phase 1 implementation plan once you approve this.
