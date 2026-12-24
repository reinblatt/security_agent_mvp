# Safe Endpoint Agent — Implementation Status

Authoritative remaining-work checklist: [IMPLEMENTATION_CHECKLIST.md](IMPLEMENTATION_CHECKLIST.md).
Update the checklist whenever implementation or acceptance status changes.

**Last updated:** December 19, 2026
**Spec:** `REBUILD_SPEC.md` (authoritative)
**Workspace tests:** 217 passing (`cargo test --workspace`)
**Lint gate:** `cargo clippy --workspace --all-targets -- -D warnings` exits 0
**Supply-chain gates:** `cargo deny check` and `cargo audit` exit 0
(`deny.toml`, `.cargo/audit.toml`)

This file records what is actually implemented and verified versus what is
scaffolded and still requires the Docker/VM lab. It is intentionally conservative:
a feature is only listed as done when an automated test exercises it.

## Implemented and tested

### `proto` — wire types, canonical bytes (§9.1–9.3)
- `Envelope` (base64 payload + exact-byte signatures + approvals), `JobBody`,
  typed `ActionParams` per action, `Action` enum, `Principal`.
- Signing prefix `b"safe-endpoint/job/v1\n"`; approval challenge
  `SHA-256(b"safe-endpoint/approve/v1\n" || payload)`.
- `deny_unknown_fields`, integers only (no floats), `validate_structure`.
- Canonical bytes are produced once and verified before parsing; the agent
  rejects payloads whose re-serialization differs (non-canonical input).
- Tests: 7.

### `crypto` — hybrid signatures + WebAuthn verifier (§6)
- Hybrid Ed25519 **and** ML-DSA-65 (RustCrypto crates); both algorithms must verify,
  duplicates and missing algorithms are rejected (Phase 6: enforced in all modes).
- `key_id = hex(SHA-256(public_key))[..16]`.
- `FileKeyStore` (private-key-on-disk lab keystore) is compiled in only under
  the `lab` feature — default builds exclude it; `crypto --no-default-features`
  builds clean.
- Minimal WebAuthn assertion verifier: `rpIdHash`, UP+UV flags, `webauthn.get`,
  challenge, origin, EdDSA + ES256 over `authData || SHA-256(clientDataJSON)`.
- Tests: 6.

### `trust` — TUF-style metadata, approver set, policy (§6.3, §9.3)
- Threshold-signed `SignedMetadata`; threshold counts distinct logical signers,
  each contributing an Ed25519 and ML-DSA-65 signature (both required).
- Root rotation: requires old-root threshold, new-root self-signature, strictly
  higher version, and an unexpired new root.
- Envelope job-signer verification against current role keys.
- `ApproverSet` (per-action/env allowlists, rp_id/origin, env thresholds) and
  `PolicyBundle` (actions, services, files, patch scopes, packages).
- Audit checkpoints (§13): Merkle root over head hashes (odd promotion,
  domain-separated empty root), hybrid-signed `AuditCheckpoint`, verification
  under the `audit-checkpoint` role with threshold enforcement.
- Signed targets + staged rollout (§11, §16 Phase 7): `TargetsMetadata` signed
  under the `module-signer` role, deterministic per-agent buckets
  (canary→staged→stable), forward-only selection, `revoked` release as the
  fleet-wide kill switch (triggers `Rollback`), and canary auto-halt from an
  error-rate threshold. `repository_base` (signed) names the artifact
  repository; `artifact_url()` maps a release to
  `{base}/targets/{kind}/{name}/{version}` and validates that name/version
  are path-safe.
- Tests: 24.

### `signer` — job envelope signing service (§4, §9.1)
- `JobSigner` signs exact payload bytes with both algorithms; `build_body`
  generates 128-bit `job_id`/`nonce` and clamps lifetime to ≤ 900 s.
- Approval objects are attached unmodified.
- Minimal HTTP service (`/healthz`, `/sign`) for API→signer separation; CLI retained.
- Tests: 2.

### `agent` — acceptance pipeline, replay, audit (§9.4, §13)
- Full ordered checks: signature → agent/tenant binding → time window →
  replay (job_id + nonce) → policy/trust versions → local policy →
  approval (mutating) → parameter validation, with the exact refusal strings
  (`bad_signature`, `wrong_agent`, `wrong_tenant`, `expired`, `not_yet_valid`,
  `replay`, `policy_denied`, `approval_missing`, `approval_invalid`,
  `self_approval`, `param_invalid`).
- Replay seen-set is committed to disk immediately after successful
  acceptance; persisted; survives restart; retention `expires_at + 120`.
- Hash-chained, agent-signed append-only JSONL audit log (`0600`), with
  attribution fields (requester, on-behalf-of, approvers, agent, action,
  result) and chain verification on open (tamper/deletion detected).
- Phase 7: `UpdateEvaluator` applies signed `TargetsMetadata` rollout decisions
  (agent/module), revoked→rollback. `WasmtimeExecutor` runs fuel-limited WASM
  with explicit WASI preopens only; `ArtifactFetcher` downloads release bytes
  from the signed `repository_base` (no redirects, size cap, sha256/length pin
  verified before return and again at load) plus an unpinned `get_bytes` for
  signed metadata documents. `tough` was evaluated and
  rejected — TUF 1.0 cannot express hybrid Ed25519+ML-DSA-65 signatures.
- Module rollout loop (`updater::ModuleUpdater`, daemon `--targets-url` /
  `--update-secs`): polls the signed `targets.json`, verifies it under
  `module-signer`, selects per-ring module releases, fetches artifacts
  hash-pinned, health-checks them in wasmtime (`run` export), adopts only on
  success, rolls back to the recorded previous version on revocation, and
  reports outcomes to ingest (`POST /agent/module-report`; aggregated
  per-(agent,module,version) counters at control-plane-mTLS-gated
  `GET /module-stats` for the canary error-rate halt decision). Per-module
  state persists in `{state_dir}/modules/`.
- Live trust/policy refresh (§6.3, `trustrefresh.rs`, daemon `--trust-url` /
  `--trust-secs`): polls the signed `root.json` / `policy.signed.json` /
  `approvers.signed.json` docs, verifies each under current trust, and adopts
  only strictly-newer versions — root rotation goes through
  `Trust::accept_root_update` (old-root threshold + new-root self-consistency).
  Replays/downgrades/forgeries are ignored; adopted docs persist under
  `{state_dir}/trust/` so restarts resume at newest verified material, and
  `load_applied` picks the highest-version *verifying* candidate across
  bootstrap + persisted docs. The processor hot-swaps trust/policy/approver
  set and both rollout updaters are rebuilt on rotation; the replay seen-set
  and audit chain are untouched. Lab e2e proves adoption, replay rejection,
  and wrong-key rejection live.
- `.status` CLI: `agent id`, `agent verify`.
- Daemon (`daemon` subcommand): mTLS poll loop with cert auto-renewal
  (`/agent/renew` at 2/3 lifetime, failure backoff), audit upload cursor,
  and scheduled inventory telemetry — `--inventory-secs N` pushes
  `agent_actions::inventory::collect()` to `POST /agent/inventory` every N
  seconds (first poll reports immediately; failures logged, never fatal).
- Tests: 35.

### `agent-actions` — typed, shell-free actions (§10)
- `fetch_file` (allowlist; opens with `O_NOFOLLOW`/no-follow, reads from the
  file descriptor, and re-checks the canonical path against policy — closing
  the path/TOCTOU gap; 1 MiB cap), `restart_service` (allowlist +
  systemd/unattended-upgrades service-name rules), `inventory`, `diagnose`.
- Patch engine re-applies patch-scope and package policy at execution time
  (defense in depth against stale envelopes); pre-checks, snapshot record,
  argv-only `apt-get` (`--force-confold`/`--force-confdef`, lock timeout;
  security-only scope uses `unattended-upgrade`, `apply_patch` pins explicit
  packages with `--only-upgrade`, never `full-upgrade`) / `dnf`, post-health
  checks against the real configured service list, and rollback that pins
  exact versions (`--allow-downgrades` / `dnf downgrade`). All package-manager
  invocations run with `DEBIAN_FRONTEND=noninteractive` +
  `DEBCONF_NONINTERACTIVE_SEEN` — the daemon has no TTY and maintainer-script
  debconf prompts otherwise hang the job (found on real Debian 12).
- Rollback scope is diff-based: after the apply step the agent re-inventories
  and persists `snapshot.changed` (name + old/new version, including
  dependency side-effects and new installs). `plan_rollback` — used by both
  failed-health auto-rollback and `rollback_patch` jobs — touches only the
  changed set: upgrades/downgrades are pinned to the old version, removals are
  reinstalled, and new installs are removed. Pinning every installed package
  (the previous behaviour) fails as soon as any old version leaves the repo.
- `CommandRunner` trait allows deterministic tests without a package manager.
- Tests: 18.

### `keyctl` — offline ceremony tooling (§6.3, §18)
- `lab-init` generates a 2-of-3 hybrid root, job-signer, approver-set, policy,
  audit-checkpoint, module-signer and tls-ca roles plus a simulated EdDSA
  WebAuthn approver, and writes signed `root.json`, `policy.signed.json`,
  `approvers.signed.json` and `keys/`. Output is verifiably loadable by `trust`.
- `publish-target`: release publishing — hashes the artifact (SHA-256 +
  length), copies it to `{mirror}/targets/{kind}/{name}/{version}` (the
  layout `TargetsMetadata::artifact_url` resolves), upserts the release into
  signed `TargetsMetadata` (loaded from `--existing` or fresh), validates,
  bumps `version`, and re-signs with the `module-signer` key. `--revoke`
  flags a release for the fleet-wide kill switch without touching artifacts;
  `--canary-permille`/`--staged-permille` override the rollout-plan ring
  boundaries. Mirror outputs are written world-readable (0644/0755) —
  artifacts are public, integrity is the signed pin.
- `forge-approval`: lab-only WebAuthn assertion forger — reads the approver
  seed from signed approver-set key material, validates approver_id/key_id/
  rp_id/origin, and emits a spec-exact `Approval` (authenticator_data +
  clientDataJSON + signature over `authData || SHA-256(clientData)`) so VM
  acceptance can exercise mutating-job approvals without a hardware token.
- `oidc-keygen`/`oidc-mint`: lab OIDC fixture — generates P-256 keys, public
  JWKs for JWKS documents, and mints ES256 JWTs with the exact claims the API
  verifier requires (iss/aud/preferred_username/tenant/kind/iat/exp). Used by
  the `api-oidc` + `jwks` lab services for live JWKS refresh/rekey acceptance;
  not for production identity.
- Tests: 4.

### `test-runner` — §15 acceptance suite (lab-independent subset)
22 integration tests covering: unsigned / unknown-key / stripped-ML-DSA →
`bad_signature`; wrong agent/tenant; expired and overlong; replay across
restart; missing/forged/AI/self/wrong-challenge/no-UV/wrong-origin approvals;
valid human approval accepts; **compromised-control-plane drill** (attacker
controls signer + DB but cannot forge a human assertion); non-allowlisted
service → `policy_denied` and audited; `fetch_file` allowlist + symlink;
patch scope/CVE parameter validation; audit attribution + tamper detection;
`keyctl lab-init` metadata verification. The `openssl s_client` handshake test
wraps the client in a timeout so a stuck openssl cannot hang the suite.
Regression tests added for the code-review fixes: fetch path/TOCTOU and
execution-time policy re-checks. Three further tests exercise the
control-plane domain (propose → approve → dispatch; vuln → patch candidate;
signed staged rollout + kill-switch rollback).

External-review hardening (Dec 21): the approval-console routes
(`/jobs/{id}/view`, `/challenge`, `/approve`) previously trusted a
caller-supplied `tenant_id` with no authentication, accepted a
caller-supplied `now` (could mint an already-expired JobBody), and took the
approval environment from the request. All three now require an
authenticated principal via `browser_context` (headers/Bearer, or the
lab-only `?principal=` query fallback), use server time, and take `env`
from the stored job record — `ApproveRequest.env` was removed entirely.
The `/ui` approval link propagates the principal in lab mode and the
console JS forwards it; lab-e2e asserts 401 for unauthenticated
challenge/approve calls. Review cleanup: committed VM scratch artifacts
(`lab/vm/pkg/` agent payload, `vm-agent.tar`, job-id/public-key `.txt`
outputs) removed and gitignored; `Dockerfile.services` bumped from
rust:1.85 to rust:1-bookworm (workspace requires ≥1.86).

### `api` — control-plane domain logic (§9.5, §12.1–12.3)
- `jobs`: the full lifecycle state machine. Read-only skips `proposed`→
  `approved`; mutating can only reach `approved` through `awaiting_approval`;
  illegal/post-terminal transitions are rejected; history is recorded.
- `rbac`: per-tool/per-env permissions. AI/System principals can never hold
  `jobs.approve` (rejected at grant time and again at authorization), approval
  is env-scoped with `*` wildcard.
- `mcp`: typed registry for all 9 tools with JSON Schemas (`additionalProperties:
  false`), param validation via `proto::ActionParams`, and mutating→
  `awaiting_approval` / read-only→`approved` shaping.
- `service`: in-memory propose/approve flow enforcing RBAC + separation of duties;
  mutating proposals return `awaiting_approval` with console URL, approval builds
  a bounded-lifetime `JobBody` for signer signing. Phase 5 adds
  `approve_with_assertions` verifying WebAuthn assertions via `crypto` against a
  configured `ApproverSet` (mocked assertions in tests).
- `vuln`: integer-only version comparison, CVE range matching with dedup and
  lowest-fix selection, severity ranking, and patch-catalog selection that
  prefers hot patches, avoids reboot, never downgrades, and yields typed
  `apply_patch` params.
- `nvd`: seed/catalog JSON validation (16 MiB cap, duplicate/empty-field
  rejection). Data loads from `NVD_SEED_PATH`/`PATCH_CATALOG_PATH` or is
  fetched over HTTP(S) via `NVD_SEED_URL`/`PATCH_CATALOG_URL` (30 s timeout),
  and can be hot-swapped at runtime through authenticated `POST /vuln/seed`
  and `POST /vuln/catalog` gated by the `vuln_data.edit` permission. Assessment
  fails closed until both halves are loaded. `/vuln/assess` returns
  `findings`, `candidates`, and ready-to-submit `apply_patch` `proposals`.
- `ui`: operator read surface — server-rendered `/ui` dashboard/jobs/audit
  pages with **zero JavaScript** (`script-src 'none'` CSP) deep-linking to the
  `/jobs/{id}` approval ceremony, plus tenant-scoped JSON read endpoints
  (`/api/jobs`, `/api/jobs/{id}`, `/api/audit` gated by `audit.read`,
  `/api/vuln/status`, `/api/policy`, `/api/inventory`). Browser auth reuses
  the API identity pipeline; `lab_auth` accepts `?principal=`/`?tenant_id=`
  query fallback. `/ui/inventory` (+ per-agent detail) proxies ingest's
  `GET /inventory` snapshot feed via `INGEST_INVENTORY_URL` +
  `INGEST_TLS_CA`/`INGEST_TLS_CERT`/`INGEST_TLS_KEY` (control-plane mTLS).
- Admin surface (§8 kill switch, §6.3 distribution): `POST
  /api/admin/enrollment-tokens` (RBAC `tokens.create`, tenant-scoped),
  `GET /api/admin/agents` (tenant-scoped listing incl. `revoked` flag),
  `POST /api/admin/agents/revoke` (RBAC `agents.reset`). These proxy to
  ingest's control-plane mTLS routes — the API never touches the store
  directly. Lab e2e proves: unauthenticated/AI-principal/cross-tenant
  refusals, token→enroll→revoke→"gets nothing" end-to-end.
- Tests: 56 lib tests, including HTTP coverage for ingestion authz,
  validation, hot-swap, the assess → propose → `awaiting_approval` flow, and
the `/ui` + `/api` read surface.

Total workspace tests: **229** (`cargo test --workspace`).

### `pki` — enrollment tokens and SPIFFE identity (§7, §8)
- Random 32-byte tokens stored/compared as SHA-256; single-use, expiring,
  constant-time compare; SPIFFE SAN build/parse and X.509 SAN extraction.
- Enrollment store refuses existing agent IDs; explicit reset required before
  re-enrollment (new cert serial).
- Tests: 5.

### `casvc` — internal TLS-CA service (§7.1)
- The only holder of the CA private key. mTLS listener (TLS 1.3, client auth
  required); `POST /issue` signs agent CSRs but only for peers whose SPIFFE
  SAN matches `--client-san` (the ingest service identity). It recomputes the
  SPIFFE SAN itself — CSR-requested SANs/extensions are never trusted.
  Mgmt-network only; agents cannot reach it.
- Tests: 1 lib (SAN gate + issuance binding).

### `ckptsvc` — audit-checkpoint signing service (§13)
- The only holder of the `audit-checkpoint` role key. mTLS listener (TLS 1.3,
  client auth required); `POST /checkpoint` signs an `AuditCheckpoint`
  (tenant_id, version, last_seq_per_agent, merkle_root over agent head hashes)
  only for peers whose SPIFFE SAN matches `--client-san` (the ingest service
  identity), then appends the `SignedCheckpoint` to
  `{publish-dir}/{tenant}/{version}.json` — create-new, never overwrite, so
  the publish store is an append-only tamper-evidence anchor. Tenant ids are
  restricted to `[A-Za-z0-9_-]` (no path traversal).
- Wired end-to-end: ingest posts per-tenant checkpoints on an interval
  (`--checkpoint-url`, `--checkpoint-secs`, default 60s) via `checkpoint.rs`'s
  `CkptClient` (reqwest mTLS); `checkpoint_versions` in `PersistedState`
  survives restart so versions never regress. Signed checkpoints are published
  to the mirror at `/checkpoints/{tenant}/{version}.json` for offline auditors,
  and `keyctl checkpoint-verify` verifies them against `root.json`. Mgmt-network
  only; agents cannot reach it.
- Lab: `ckpt` service + `checkpointstate` volume, e2e probes cover the mTLS
  SAN gate and signature verification + tamper rejection.
- Tests: lib (SAN gate, hybrid sig count, append-only conflict, tenant
  traversal rejection) + ingest `checkpoint_versions_commit_audit_heads`.

### `ingest` — mTLS server and agent-facing handlers (§7, §8)
- TLS 1.3-only aws-lc-rs server configs: mTLS for agent routes, no-client-auth
  for `/enroll`; requires `X25519MLKEM768` as preferred KEX.
- Cert issuance is delegated: `/enroll` + `/agent/renew` keep enrollment
  policy here (token validation, identity binding, serial allocation,
  revocation) but sign via `casvc` over mTLS (`--ca-url`/`--ca-tls-*`,
  `ingest-ca-client` identity). The embedded `CaIssuer` remains for tests;
  the CA key is not mounted on the ingest container.
- §8.3 hardening (external-review pass): `/enroll` re-derives `agent_id`
  from the presented `identity_ed25519`/`identity_ml_dsa` pubkeys via the
  shared `crypto::agent_id` (single implementation used by both agent and
  ingest) and rejects mismatches — a token holder can no longer claim an
  arbitrary agent id. `POST /agent/result` only accepts results for
  job_ids present in the persisted `job_agents` dispatch map owned by the
  caller's SAN identity (forged/foreign results → 400/401). TLS handshake
  is bounded by the same 10s timeout as header reads (slow-loris).
- HTTP handlers: `/enroll`, `/agent/renew`, `/agent/jobs`, `/agent/result`,
  `/agent/audit`, `/agent/inventory`; identity for mTLS routes derived only
  from verified client-cert SPIFFE SAN. `POST /agent/inventory` (§12) accepts
  scheduled telemetry pushes (JSON object, ≤1 MiB) bound to the caller's
  agent id — no dispatched job required. The HTTP reader is Content-Length
  driven (4 MiB body cap) so inventory payloads larger than the old fixed
  buffer are handled correctly. `POST /agent/audit` (§13) re-verifies each batch's
  sequence/`prev_hash` linkage and hybrid signatures against the
  enrollment-bound audit identity key before storing — edited or deleted
  entries are rejected. The agent daemon uploads new entries every poll with
  a persisted `audit-upload.seq` cursor. Successful `inventory`/`vuln_assess`
  results are retained per agent as inventory snapshots, exposed read-only via
  `GET /inventory` on the mTLS listener, gated to configured
  control-plane SPIFFE SANs (`--control-plane-san`).
- HTTP stack: axum router over hyper HTTP/1.1 on rustls TLS 1.3 (both
  listeners). The peer cert's SPIFFE SAN is extracted per connection and
  injected as a request extension — agent routes authenticate it via the
  enrollment store, control-plane routes require `--control-plane-san`
  membership. Timeouts: 10s header-read, 30s per request, 4 MiB body cap.
- Durability (`--state-dir` JSON snapshot or `--database-url` Postgres,
  mutually exclusive): every mutation write-throughs the full
  `PersistedState` — enrollment store, cert-serial counter, pending job
  queue, results, audit heads/entries, and inventory snapshots. Postgres
  writes go through a dedicated writer thread (sync service API unchanged);
  the lab runs ingest on the shared `db` service's `ingest_state` table.
  Bootstrap token/agent files seed-if-absent so a restart cannot reset token
  `uses` (replay) or clear a revocation/renewed serial. `module_stats` is
  deliberately excluded — a rolling health window, not evidence. Lab e2e
  proves restart survival end-to-end via the control-plane-mTLS
  `POST /admin/restart` shim + container restart policy, now against
  Postgres.
- Job delivery is at-least-once end-to-end: `GET /agent/jobs` clones the
  queue without draining; an envelope is dequeued only when the agent's
  result report is recorded (`record_result` acks by job_id). Enqueue
  requires a parseable JobBody so every queued job is acknowledgeable.
  Redelivery after a lost result produces a seen-set replay-refusal that
  still acks; a replay-refusal never overwrites a real terminal result.
  Limitation (documented MVP scope): full-state rewrite per mutation —
  O(state size); a normalized schema is production hardening. The Postgres
  writer holds one connection and does not reconnect on outage — a database
  restart requires an ingest restart.
- Admin routes on the control-plane mTLS listener (§8): `POST
  /admin/enrollment-tokens` (tenant/env/max_uses/ttl → single-use hashed
  token), `GET /admin/agents` (tenant-scoped enrollment listing),
  `POST /admin/agents/revoke` (sets `revoked`; auth/dispatch/renew all refuse
  immediately, and the agent is dequeued from pending job bindings). Every
  mutation write-throughs persistence. `renew` checks revocation before body
  validation so a revoked agent gets 401 regardless of request shape.
- Tests: 18 lib (incl. audit chain/tamper/binding, inventory snapshots,
  telemetry pushes, state-dir restart roundtrip) + 3 transport handshake +
  2 HTTP integration.

### `agent` — mTLS transport/client (§7)
- Fail-closed transport config: private root only, TLS 1.3 only, aws-lc-rs,
  `X25519MLKEM768` preferred, SPKI pin verifier, client cert required.
- Minimal async JSON client for `/agent/*` routes; every request is bounded
  (8 MiB response cap, 30 s overall deadline) so a stalled or hostile peer
  cannot pin or exhaust the daemon (external-review hardening).
- Tests: 3 transport unit + 3 transport handshake + 1 HTTP integration.

### `packaging/` — Debian package + systemd units
- `safe-endpoint-agent` .deb ships all seven binaries, six hardened systemd
  units (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`,
  `RestrictAddressFamilies`, per-service `ReadWritePaths`), env-file config
  pattern (`/etc/safe-endpoint/<svc>.env`), and a `postinst` creating the
  `safe-endpoint` system user + state dirs.
- `packaging/Dockerfile.deb` builds the .deb reproducibly in Docker;
  `packaging/build-deb.sh` assembles from prebuilt binaries via `dpkg-deb`.
- `docs/PACKAGING.md` covers build, first-time PKI/trust provisioning,
  agent enrollment, repeatable-flag drop-ins, backups, and monitoring.
  `docs/RUNBOOKS.md` gained Backup/restore, Monitoring, and a key-protection
  status/roadmap section (HSM/KMS cannot yet hold hybrid ML-DSA keys;
  `KeyStore` seam awaits TPM/OS implementation).
- Verified: `systemd-analyze verify` clean; .deb builds in Docker; all
  binaries execute from the extracted package; **installed and run on a
  real Ubuntu 24.04 VM** — enroll over mTLS, job dispatch/execute/result,
  inventory telemetry, live trust refresh all verified (this caught a
  postinst ownership bug and a wrong-port env example, both fixed).
- Agent key protection (review step 5, agent side): `crypto::tpm::TpmKeyStore`
  seals the hybrid identity seed into a TPM 2.0 sealed-data object
  (`tss-esapi`, `tpm-keystore` feature, Linux only). Verified end-to-end on
  the VirtualBox Ubuntu 24.04 VM with vTPM 2.0: enroll → sealed blob →
  daemon under systemd → stable agent_id across restarts → live polling +
  inventory. Required a systemd drop-in (`BindPaths` + `DeviceAllow` for
  `/dev/tpmrm0`) and `safe-endpoint` membership in the `tss` group — both
  documented in `docs/PACKAGING.md` and handled by `postinst`.
- Remaining key-protection work: server-side role keys (signer, casvc,
  ckptsvc, ingest DB) are still files — HSM/KMS cannot yet hold hybrid
  ML-DSA keys (see RUNBOOKS roadmap); offline root ceremonies already
  documented.

## Scaffolded — requires lab / later phases

These crates and directories are placeholders or partially implemented; they
compile but lack the network/HTTP/DB pieces. They correspond to spec phases not
implementable in this environment (no Docker/VMs, no lab mirror/TUF distribution):

- `crates/pki` (Phase 2): `CaIssuer` performs real CSR issuance — rcgen
  verifies the CSR self-signature, forces `IsCa::NoCa` + clientAuth EKU +
  digitalSignature KU, stamps the SPIFFE SAN computed server-side (CSR
  extensions are never copied), backdates `not_before` 5 min, and issues
  7-day certs (§7.1). `set_cert_ttl_secs` is a lab-only override; in the
  lab it is set on `casvc` (`--cert-ttl-secs 300`) so bounded runs
  exercise renewal.
  Enrollment store enforces single-use hashed tokens, no silent
  re-enrollment, and admin-reset re-enrollment.
- `crates/api` (Phase 4/5): Axum HTTP routes, MCP tool catalog/proposal routes,
  console routes, in-memory and PostgreSQL stores, migrations, and signer HTTP
  client wiring are implemented, including optional signer mTLS configuration.
  The lab-only principal header and API-key registry (SHA-256 key hashes,
  principal, tenant allowlist, and permissions) are usable. API startup
  validates the registry and provisions configured permissions. Generic
  OIDC/JWT support verifies issuer, audience, expiry and JWKS `kid`, with
  `preferred_username`, `tenant`, and `kind` claims; JWK algorithm binding and
  symmetric-key rejection are enforced. The JWKS cache refreshes periodically
  (`OIDC_JWKS_REFRESH_SECS`, default 300s) through `api::jwks`; a failed fetch
  retains the previous key set (unit-tested), and lock-update failures are
  reported rather than treated as successful refreshes. API startup fails closed
  unless exactly one identity mode is configured. Tenant-scoped PostgreSQL
  acceptance passed in the live compose lab: a persisted tenant-a job returned
  200 for tenant-a, 404 to another tenant, and 400 for an authenticated/request
  tenant mismatch.
- `crates/console` (Phase 4/5): decoded-job approval view, strict CSP, and browser
  WebAuthn assertion/attestation ceremony code are present. Assertion verification
  and approver-set handling are implemented in the domain/crypto paths.
  **Verified live (Dec 23):** a real platform authenticator (Windows Hello,
  `authenticatorAttachment: 'platform'` in the register ceremony) enrolled via
  `navigator.credentials.create` → `keyctl approver-add` → signed approver-set v2
  → agent trust-refresh adoption → browser `credentials.get` approval of a
  `restart_service` mutation → API and agent both verified the assertion
  (§9.3). A roaming FIDO2 security key remains untested (hardware-gated).
- `lab/` (Phase 3/7): Docker compose, apt/dnf mirrors, planted faults, VMs.
- ~~Not yet: `targets.json` distribution~~ **Done (Dec 21):** agents poll the
  signed `targets.json` from the mirror (`--targets-url`), verify it under
  `module-signer`, and run the module rollout loop above; the lab mirror
  (nginx on the agents network) serves `targetsstate` written by
  `keyctl publish-target`, and `agent-ubuntu-staging` now runs as the second
  daemon so canary/stable rings are exercised live. Bad-build canary
  halt/rollback lab acceptance passes (see IMPLEMENTATION_CHECKLIST Phase 7).
  Agent *binary* self-update is implemented and lab-verified (Dec 21):
  `agent run` is a supervisor that swaps `{state_dir}/self-update/bin/active`
  only after the candidate survives a supervised health window (`bin/prev`
  is the rollback target; failed versions are suppressed, revoked running
  versions trigger restore). The same signed `targets.json` + ring plan
  drives `TargetKind::Agent` releases; lab-e2e proves canary adopt → bad
  `/bin/false` build health-window rollback + suppression → good 1.2.0
  adopt → revoke → rollback to previous. Still not done: WebAuthn
  end-to-end against a roaming FIDO2 security key (platform
  authenticator verified — see console note above),
  dnf end-to-end downgrade (apt downgrade proven via snapshot repo; Rocky
  has no public snapshot archive — needs local mirror/keepcache),
  Ubuntu 24.04 SSH.

## Supply-chain gates

- `deny.toml` + `.cargo/audit.toml` drive `cargo deny check` and `cargo audit`
  in CI. Advisories reachable only through sqlx's *disabled* optional backends
  (`rsa` via mysql, `libsqlite3-sys` via sqlite) are ignored with documented
  justification in `.cargo/audit.toml`; `rustls-pemfile`'s unmaintained notice
  is ignored pending migration to `rustls-pki-types` `PemObject`.
- Dependency refresh (post-audit): `wasmtime` 36.0.19 → 36.0.25 (clears 10+
  RustSec advisories), `ed25519-dalek` 2 → 3, `p256` 0.13 → 0.14,
  `jsonwebtoken` 10 → 12 (clears `rsa`/`curve25519-dalek`/`crypto-bigint`
  advisories), `rand` 0.8 → 0.10 (`OsRng` → `rand::rng()`).

## Lab validation

- `lab/scripts/run-lab.ps1` builds the lab image and runs a bounded core stack:
  db/init, ca, ingest, signer, API, mirror, and the enrollment agent.
- The bounded core lab passed its end-to-end runner on Docker Desktop:
  private-CA TLS, wrong-CA rejection, mTLS client enforcement, SPIFFE enrollment,
  single-use enrollment, forged-envelope refusal, API tools, and signer/API
  health checks.
- `lab/scripts/run-phase3.ps1` builds Debian, Ubuntu, and Rocky action hosts and
  runs bounded apt/dnf inventory and update-plan checks.
- `lab/vm/Vagrantfile` defines Ubuntu 24.04, Debian 12, and Rocky 9 VM acceptance
  hosts, with VirtualBox and Hyper-V providers. `lab/scripts/run-vm-acceptance.ps1`
  validates the topology and supports Ubuntu boot plus snapshot-smoke acceptance.
- Debian 12 and Rocky 9 VM boxes boot and provision on VirtualBox. Debian 12
  snapshot restore removed a post-baseline marker; Rocky 9 snapshot restore did
  the same, and SELinux reports enforcing in targeted mode.
- PostgreSQL API persistence was exercised directly with PostgreSQL 17:
  migrations created the expected tables, a job survived API restart, and the
  record remained readable. The lab Compose database URL now uses the configured
  `postgres` account instead of a nonexistent `api` account.
- Generic OIDC/JWT identity was exercised against a local RS256 issuer and JWKS:
  the matching issuer/audience/tenant token reached job lookup (404 for missing
  job), while a mismatched tenant claim was rejected with 401. The startup JWKS
  cache now refreshes periodically (`OIDC_JWKS_REFRESH_SECS`, default 300s).
- **JWKS refresh/rekey live acceptance (bounded lab):** a dedicated `api-oidc`
  service runs the API in OIDC mode against a `jwks` nginx serving a rekeyable
  `oidcstate` volume (`OIDC_JWKS_REFRESH_SECS=2`). `keyctl oidc-keygen`/
  `oidc-mint` mint real ES256 JWTs. lab-e2e proves: missing bearer → 401,
  valid JWT → 200 on `/api/jobs`, unknown signing key / unknown `kid` /
  tenant-claim mismatch → 401, live rekey adoption within the refresh
  interval, pre-rekey token rejection, and failed-refresh retention of the
  last good key set.
- The API↔signer mTLS path is now the permanent lab topology: `lab-init`
  issues a signer server cert (SAN `signer`) and an API client cert from the
  lab CA; the signer serves TLS 1.3 with required client auth and the API
  connects via `SIGNER_TLS_CA/CERT/KEY`. `lab-e2e.sh` asserts plaintext is
  refused, no-client-cert and wrong-CA handshakes fail, and the full
  proposal → approval → sign → dispatch flow works over mTLS.
- MCP job reads and console/challenge/approval routes require a `tenant_id`
  parameter and enforce it against the stored job. This is tenant isolation at
  the HTTP/domain boundary. Lab identity additionally requires `x-safe-tenant`
  and rejects requests whose authenticated tenant differs from the job/request
  tenant. Production SSO/API-key/session identity is still the integration
  boundary and must not rely on these lab headers.
- Container phase 3 smoke checks passed for Debian apt and Rocky dnf package
  inventory/update planning.
- **Real VM acceptance (VirtualBox, NAT via 10.0.2.2):** a single
  `x86_64-unknown-linux-musl` static agent binary (built in a container,
  `lab/vm/musl-target`) runs on Debian 12 and Rocky 9. Both VMs completed real
  §8 `agent enroll` over mTLS, run the agent as an enabled systemd service,
  push scheduled inventory telemetry, and execute dispatched jobs:
  - `inventory` job: accepted → succeeded, hybrid-signed audit chain.
  - `apply_patch` on **Debian 12** (apt): `apt-utils` + `distro-info-data`
    upgraded for real; post-health check passed; `snapshot.changed` recorded
    the exact delta (including dependency side-effects).
  - `apply_patch` on **Rocky 9** (dnf, SELinux **Enforcing**): `at`/`acl`/
    `libacl` upgraded for real; no AVC denials.
  - `diagnose_host` on Debian 12 with a planted failed systemd unit: bundle
    correctly reported `planted-fault.service` under `services.failed`
    (verified on-host via the `diagnose_dump` lab helper binary).
  - `patch_host` security scope on Debian 12 correctly failed closed when
    `unattended-upgrade` hit a grub-pc dpkg postinst failure (VM lacks GRUB
    device config) — snapshot was still taken and the failure audited; after
    preseeding `grub-pc/install_devices` and `dpkg --configure -a` the apt
    state is clean.
  - `rollback_patch` **succeeded end-to-end on Debian 12**: after adding a
    `snapshot.debian.org` archive entry (2025-10-01, when `0.58+deb12u5` was
    current) the agent downgraded `distro-info-data` u7→u5 for real
    (accepted→succeeded, verified via `dpkg -l`). Without an artifact source
    for superseded versions the same job correctly fails — stock Debian/Rocky
    repos do not retain old versions, so production rollback needs a local
    mirror, snapshot repo, or keepcache (ops requirement, documented in
    DECISIONS).
  - **Reboot persistence (both VMs):** `vagrant reload` full power-cycle on
    Debian 12 and Rocky 9 — agent auto-started via systemd, reconnected mTLS
    with the persisted client cert (no re-enroll), telemetry resumed; SELinux
    still Enforcing on Rocky 9. VirtualBox `snapshot save` also verified.
  - **Idle RSS gate PASSED on real hardware:** ~7.5 MB VmRSS (debian12),
    ~7.6 MB (rocky9) — well under the 20 MB budget.
- Mutating-job approvals on VMs use `keyctl forge-approval` (lab-only)
  against the simulated EdDSA approver; envelopes are signed by the lab
  `signer` service and dispatched via the mTLS `/dispatch` route (control-plane
  client cert, SAN-gated).
- **CSR issuance/renewal acceptance (bounded lab):** `lab-e2e.sh` now proves
  the full §7.1/§8.8 path — `/enroll` issues a real rcgen-signed client cert,
  fail-closed renew probes pass (no client cert → 401, malformed CSR → 400
  with the existing cert unburned, CA-signed cert for an unenrolled agent →
  401), and the agent-enroll daemon auto-renews at 2/3 lifetime: lab ingest
  runs `--agent-cert-ttl-secs 300`, the daemon POSTs `/agent/renew` over
  mTLS, atomically replaces `client.pem`, rebuilds the transport, and the
  renewed cert (new serial, same SPIFFE SAN) is verified over mTLS — the
  signature comes from `casvc`, not ingest. VM agents enrolled via
  `vm-token-*` get the same 300s certs and renew continuously during
  acceptance runs.
- Ubuntu 24.04 VM bootstrap is verified on this workstation with Vagrant 2.4.9
  and VirtualBox 7.2.24: the box cold-boots, provisions, and a snapshot restore
  removes a marker written after baseline. Ubuntu reboot acceptance passed twice
  with `vagrant reload` after provisioning `ssh.service` directly and pinning
  the Ubuntu forwarded SSH host port to 2202 (Ubuntu 24.04 socket activation
  was unreliable across reload on this VirtualBox/host combination). An isolated
  Hyper-V provider probe was blocked because Vagrant is not running with
  administrative privileges. Debian 12 reboot/persistence acceptance passed on
  VirtualBox for both Debian 12 and Rocky 9 (see Lab validation).
- Starting every compose service in one run exceeded this host's Docker Desktop
  resource limit (exit 137). Full-stack VM/action services should be run
  explicitly or with a resource profile appropriate for their acceptance scope;
  the bounded core runner is the default smoke test.

## Notes

- `Cargo.toml` keeps a workspace dependency catalog for upcoming phases; cargo
  emits `unused workspace dependency` notes for entries not yet consumed. These
  are informational and do not fail `clippy -D warnings` (exit code 0).
- ML-DSA signing is stack-heavy in debug builds; the `ml-dsa` `alloc` feature is
  enabled to avoid test-thread stack overflows.

## Resume handoff — December 19, 2026

- Latest CI and CodeQL checks pass on commit `90d250d`
  (`fix(vm): stabilize Ubuntu reboot SSH`).
- Ubuntu 24.04 VirtualBox reboot/SSH acceptance passed twice with
  `vagrant reload` after direct `ssh.service` provisioning and a pinned
  forwarded host port of 2202.
- The remaining Hyper-V/alternate-provider reboot blocker requires elevated
  terminal privileges in the current session.
- ~~Recommended next implementation target: full CSR issuance/renewal
  acceptance~~ **Done (Dec 19):** `CaIssuer` issues real certs; lab-e2e
  covers enroll issuance, fail-closed renew probes, and daemon auto-renewal
  (TTL set on casvc). Phase 2 is now fully checked.
- ~~Other ready roadmap candidates~~ **Done (Dec 19–21):** signer API mTLS
  compose acceptance; JWKS refresh/rekey live acceptance (`api-oidc` +
  `jwks` services, `keyctl oidc-keygen`/`oidc-mint`); bad-build canary
  halt/rollback lab acceptance (agent module rollout loop + ingest
  module-stats + live two-agent ring gating).
