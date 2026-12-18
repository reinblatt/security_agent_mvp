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

## Phase 8
- Vuln seed/catalog can be loaded from files (`*_PATH`) or fetched over HTTP(S) (`*_URL`, 30 s timeout, 16 MiB cap) at startup, and hot-swapped at runtime via authenticated `POST /vuln/seed` / `POST /vuln/catalog` requiring the new `vuln_data.edit` RBAC permission. Assessment still fails closed until both halves are loaded. `/vuln/assess` returns ready-to-submit `apply_patch` proposals per candidate.

## Code-review hardening (external review findings)
- `fetch_file` now opens `O_NOFOLLOW` (Unix), stats and reads through the same descriptor, and treats the canonicalized path as the authoritative policy check — non-canonical spellings of allowlisted files work, symlink escapes are refused. Acceptance accepts the raw or lexically-normalized spelling; execution re-checks canonical.
- Patch scope/package policy is re-checked inside `agent-actions` at execution time (not only at acceptance), and `rollback_patch` re-validates snapshot package names against the live policy — a downward policy rotation cannot resurrect removed packages.
- `issued_at` lower-bound refusal removed; validity is `issued_at <= now + skew`, `now <= expires_at`, lifetime <= 900 s.
- `safe_argument` split into `safe_package_name` / `safe_service_name` / `safe_snapshot_id` / `safe_cve_id`.
- Patch/rollback health checks now use `policy.allowed_services` instead of an empty list.
- apt `security` scope without explicit packages now runs `unattended-upgrade` (security-pocket origins only) instead of a full `apt-get upgrade`; absent binary fails the job closed.
- `FileKeyStore` is gated behind the non-default `crypto/lab-keystore` feature; `agent` forwards it via its own default `lab-keystore` feature and `agent::load_identity_key` fails closed without it. `keyctl`/`signer` (lab ceremony tools) enable it explicitly.
- TLS SPKI extraction uses `x509-parser` instead of a hand-rolled DER walker.
