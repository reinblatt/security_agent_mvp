# Decisions

## Phase 0-3 baseline (recorded during Phase 4 work)
- Workspace manifest was incomplete/invalid (`aws-lc-rs` duplicated, `rustls` default-features malformed, missing workspace dependency entries). Fixed to match existing `Cargo.lock` pinned versions; no dependency upgrades.
- `rustls` kept with `tls12` feature only because existing lock/build uses it; TLS configs still enforce TLS 1.3 only. Follow-up: remove `tls12` feature when dependency graph allows.

## Phase 4
- API uses an in-memory store for jobs/approvals/audit events in this phase; storage trait boundary is kept for Postgres/SQLite backends (spec §12.4) in a follow-up.
- Signer runs as a separate HTTP service (`/sign`) called by API; production deployment must place it behind internal mTLS (lab wiring uses private network). No approval decision in signer.
- Console is a minimal WASM-exported decoder/view-model for JobBody plus static HTML shell; full WebAuthn UX remains Phase 5.
- Lab compose is updated as a skeleton wiring services; full Dockerfiles/images and end-to-end lab execution require the lab environment.

## Phase 5
- API approval verification uses `crypto::verify_webauthn_assertion`/`verify_webauthn_approval` only (no `webauthn-rs` integration in API). Console remains static HTML+JS guidance (no WASM bindings). Tests use mocked assertions only (no virtual authenticator in CI). Scope limited to in-memory `ApiService` (no axum HTTP routes yet).

## Phase 6
- `crypto` feature `prod-hybrid-required` added (default-off). Hybrid verification already requires both Ed25519 and ML-DSA in all modes; enforcement is global (reject single-alg). `keyctl lab-init` unchanged.

## Phase 7
- Custom verifier for signed targets metadata (no `tough` yet). Agent evaluates rollout via `UpdateEvaluator` (artifact/module decisions only; no binary self-replace). WASM runtime is a stub (`StubWasmExecutor`) verifying hash/length; real `wasmtime` sandbox later. Unit/integration tests only (no lab wiring).
