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
- Custom verifier for signed targets metadata instead of `tough`: TUF 1.0.0 signature schemes (Ed25519/ECDSA/RSA only) cannot express the required hybrid Ed25519+ML-DSA-65 signatures, so `tough` was evaluated and rejected; `TargetsMetadata` already provides the equivalent TUF-style properties (signed, expiring, threshold, staged rollout, revocation kill-switch). `tough` removed from workspace deps.
- Agent evaluates rollout via `UpdateEvaluator` (artifact/module decisions only; no binary self-replace). WASM execution via `WasmtimeExecutor` (fuel-limited, WASI preopens only); `StubWasmExecutor` retained for tests.
- Artifact transport: `agent::fetch::ArtifactFetcher` downloads the bytes pinned by a `TargetRelease` from the signed `TargetsMetadata.repository_base` (`{base}/targets/{kind}/{name}/{version}`). HTTP/1.1 only, no redirects, 256 MiB default cap; HTTPS uses the same private-root + SPKI-pin rustls config family as the ingest transport. sha256/length verified on receipt and again at executor load. Distribution of `targets.json` to agents and the lab mirror service remain unwired (lab-blocked).
- Release publishing is a `keyctl` ceremony step, not a service: `keyctl publish-target` hashes the artifact, writes it to the `{mirror}/targets/{kind}/{name}/{version}` layout, upserts the release into `TargetsMetadata`, validates, and re-signs with the offline `module-signer` key. `--revoke` flips the kill-switch bit. Keeping publication offline preserves the "no online server alone authorizes" property; the mirror is a dumb byte host.

## Telemetry
- Scheduled inventory uses a dedicated agent→ingest push (`POST /agent/inventory`, mTLS, identity from client-cert SAN) rather than a synthetic job result: it needs no dispatch, survives queue backlogs, and ingest stores it as a `telemetry` snapshot. The ingest HTTP reader was made Content-Length driven (4 MiB cap) because inventory JSON exceeds the old fixed buffer.

## Phase 8
- Vuln seed/catalog can be loaded from files (`*_PATH`) or fetched over HTTP(S) (`*_URL`, 30 s timeout, 16 MiB cap) at startup, and hot-swapped at runtime via authenticated `POST /vuln/seed` / `POST /vuln/catalog` requiring the new `vuln_data.edit` RBAC permission. Assessment still fails closed until both halves are loaded. `/vuln/assess` returns ready-to-submit `apply_patch` proposals per candidate.

## UI approach
- Two-surface model (matches industry step-up-auth pattern): the approval ceremony stays a thin static HTML+JS(+WASM) page under strict CSP signing exact payload bytes; the daily-driver control plane is server-rendered read-only pages (`/ui`: dashboard, jobs, inventory, audit) with **no JavaScript** and `script-src 'none'`. A React SPA was deferred — `/api/*` JSON endpoints (tenant-scoped jobs/audit/inventory/vuln-status/policy) are the shared backend a future SPA consumes. Browser auth uses the same identity pipeline; `lab_auth` mode accepts `?principal=`/`?tenant_id=` query params as a fallback since browsers cannot set headers — production gets identity from the authenticating proxy.
- Agent inventory reaches the UI via ingest, not a new agent→api channel: successful `inventory`/`vuln_assess` job results already flow to `POST /agent/result`; ingest now retains the latest per agent and exposes them on `GET /inventory` gated to control-plane SPIFFE SANs. The shared dispatch token is gone: control-plane routes (`/dispatch`, `/results`, `/audit`, `/inventory`, `/module-stats`, `/admin/restart`) live only on ingest's mTLS listener and require a client cert whose SAN matches `--control-plane-san`. The API authenticates with `INGEST_TLS_CA/CERT/KEY`; agent certs and the enroll listener get 404.
- Certificate issuance is split into a dedicated `casvc` service so the internet-facing ingest never holds the CA private key. Ingest keeps enrollment *policy* (token validation, agent identity binding, serial allocation, revocation) and delegates only the *signature* to `POST /issue` over mTLS, authenticated by the `ingest-ca-client` SPIFFE SAN (`--client-san`). casvc owns the trust domain and recomputes the agent SAN itself; CSR-requested extensions are never trusted. casvc sits on the mgmt network only — agents cannot reach it. The embedded `CaIssuer` remains in ingest for unit tests and offline tooling.

## Code-review hardening (external review findings)
- `fetch_file` now opens `O_NOFOLLOW` (Unix), stats and reads through the same descriptor, and treats the canonicalized path as the authoritative policy check — non-canonical spellings of allowlisted files work, symlink escapes are refused. Acceptance accepts the raw or lexically-normalized spelling; execution re-checks canonical.
- Patch scope/package policy is re-checked inside `agent-actions` at execution time (not only at acceptance), and `rollback_patch` re-validates snapshot package names against the live policy — a downward policy rotation cannot resurrect removed packages.
- `issued_at` lower-bound refusal removed; validity is `issued_at <= now + skew`, `now <= expires_at`, lifetime <= 900 s.
- `safe_argument` split into `safe_package_name` / `safe_service_name` / `safe_snapshot_id` / `safe_cve_id`.
- Patch/rollback health checks now use `policy.allowed_services` instead of an empty list.
- apt `security` scope without explicit packages now runs `unattended-upgrade` (security-pocket origins only) instead of a full `apt-get upgrade`; absent binary fails the job closed.
- `FileKeyStore` is gated behind the non-default `crypto/lab-keystore` feature; `agent` forwards it via its own default `lab-keystore` feature and `agent::load_identity_key` fails closed without it. `keyctl`/`signer` (lab ceremony tools) enable it explicitly.
- TLS SPKI extraction uses `x509-parser` instead of a hand-rolled DER walker.

## Re-review residuals + supply-chain gates
- `SeenSet` commit timing confirmed closed: `Processor::process` commits the seen-set immediately after successful `evaluate` and before returning `Accepted`; commit failure propagates and the job is never executed. `evaluate` stays public for the acceptance-test harness; its doc now states callers must commit. Regression test `accepted_job_commits_seen_set_before_returning` asserts durability on disk before `process` returns.
- `POST /agent/audit` (§13) implemented: ingest verifies batch seq/`prev_hash` linkage and hybrid signatures against the audit-identity pubkeys bound at enrollment (`identity_ed25519`/`identity_ml_dsa`, now populated by `agent enroll`), stores verified entries per agent, and rejects tampered/deleted entries. Agent daemon uploads `entries_after(cursor)` each poll in `MAX_AUDIT_BATCH` chunks with a persisted `audit-upload.seq` cursor; rejection fails the poll (no silent skip).
- OIDC JWKS refresh extracted to `api::jwks` (`refresh_jwks_once` + `spawn_jwks_refresh`) with an injectable fetcher; failed refreshes retain the previous key set (unit-tested).
- Supply-chain gates enabled: `deny.toml` (licenses/bans/sources/advisories) and `.cargo/audit.toml`. `cargo deny check` and `cargo audit` pass in CI.
- Dependency upgrades driven by `cargo audit`: `wasmtime` `=36.0.19`→`=36.0.25` (10+ advisories), `ed25519-dalek` 2→3, `p256` 0.13→0.14, `jsonwebtoken` 10→12 (also clears `rsa`/`curve25519-dalek`/`crypto-bigint` advisories), `rand` 0.8→0.10 (`OsRng`→`rand::rng()`/`SysRng` API change). `rand` gained the `sys_rng` feature.
- Remaining audit ignores are documented: `rsa`/`libsqlite3-sys` advisories exist only behind sqlx's disabled mysql/sqlite features (`.cargo/audit.toml`); `rustls-pemfile` unmaintained notice ignored pending `rustls-pki-types` `PemObject` migration.

## VM acceptance findings (VirtualBox, real Debian 12 / Rocky 9)
- `SystemRunner` sets `DEBIAN_FRONTEND=noninteractive` + `DEBCONF_NONINTERACTIVE_SEEN` for all package-manager invocations: the daemon has no TTY, and a maintainer-script debconf prompt (grub-pc postinst) hung a real job indefinitely.
- Rollback is diff-based, not whole-inventory: after apply, the agent re-inventories and persists `snapshot.changed` (old/new versions, including dependency side-effects and new installs). `plan_rollback` pins only changed packages — upgrades/downgrades to the old version, removals reinstalled, new installs removed. The previous whole-snapshot pin generated ~370 version pins that cannot succeed once any old version leaves the distro repo.
- End-to-end downgrade proven on Debian 12 by adding a `snapshot.debian.org` archive entry for the period when the old version was current — `rollback_patch` then downgraded `distro-info-data` u7→u5 for real. Stock Debian/Rocky repos do not retain superseded versions, so production rollback needs an artifact source for old versions (local mirror, snapshot repo like snapshot.debian.org, dnf keepcache, or pre-staged debs/rpms) — ops requirement, not an agent bug. Rocky has no public snapshot archive; dnf downgrade acceptance needs a local artifact source.
- Lab VM policies use per-distro `allowed_services` (`ssh` on Debian, `sshd` on Rocky) because `allowed_services` doubles as the post-patch health check; the shared lab policy listing `nginx` would fail health on hosts without nginx and trigger auto-rollback.
- Mutating-job acceptance on VMs uses `keyctl forge-approval` (lab-only): it forges a spec-exact WebAuthn `Approval` from the simulated EdDSA approver seed for the offline ceremony pipeline (signer `/sign` → `/dispatch` shim). Not for production use.
- Agent binary for VM acceptance is built `x86_64-unknown-linux-musl` in a container (`lab/vm/musl-target`, git-ignored) — one static binary runs on all target distros regardless of host glibc.
