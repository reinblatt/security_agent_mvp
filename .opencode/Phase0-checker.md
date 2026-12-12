name: phase-0-checker
description: Phase 0 verification plan
---

# Phase 0 Verification Plan

## CI Checks for Phase 0

### 1. `cargo fmt --check`
Expected output: empty (empty files pass trivially)

### 2. `cargo clippy -D warnings --tests`
Expected output: empty (no warnings from stub code)

### 3. `cargo test --workspace`
Expected output: `[..] running 1 test.. ok` (1 noop test per crate)

### 4. `cargo deny check licenses`
Expected output: no issues for Phase 0 dependencies (only thiserror/serde at latest)

### 5. `cargo audit`
Expected output: no warnings

### 6. Lab compose validation
Docker Compose validates syntax automatically; no specific tool required.

## Summary

Phase 0 = CI + workspace scaffolding. No actual security code yet—just empty crates and a docker-compose skeleton. All acceptance tests in §15 require implementation from Phases 1-7.

---

Current status: Workspace created, Cargo.toml configured, all 12 crates have placeholder files. Ready to report back when you confirm CI runs clean.
