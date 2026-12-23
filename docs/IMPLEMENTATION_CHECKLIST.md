# Safe Endpoint Agent — Implementation Checklist

This is the maintained source of truth for remaining implementation and acceptance
work. [STATUS.md](STATUS.md) summarizes evidence; [REBUILD_SPEC.md](../REBUILD_SPEC.md)
defines exit criteria.

Legend:
- `[x]` completed and externally/automatically verified
- `[~]` partially implemented; acceptance or hardening remains
- `[ ]` not completed

Update this file whenever implementation or acceptance status changes. Link to
the test, command, or lab evidence for completed items rather than relying on
test counts.

## Build phases

- [~] Phase 0 — workspace, CI, lab skeleton
  - [x] Workspace builds and `cargo test --workspace` passes
  - [x] `cargo fmt --check` passes
  - [x] `cargo clippy --workspace --all-targets -- -D warnings` passes
  - [x] Cargo deny/audit CI gates are fully established (`deny.toml` +
    `.cargo/audit.toml`; `cargo deny check` and `cargo audit` green locally)
  - [~] Minimal Docker lab bring-up: Linux CI container test/clippy gate passes;
    `lab/scripts/run-lab.ps1` builds the shared lab image and the core compose
    stack (db/init/ingest/signer/api/enrollment agent) passes lab-e2e TLS,
    mTLS, enrollment, forged-envelope checks, and API read-only proposal signing +
    ingest dispatch checks
- [x] Phase 1 — proto, signing, trust, agent acceptance core
  - [x] Envelope/JobBody canonical bytes and typed params
  - [x] Agent ordered acceptance, replay, and audit units
- [x] Phase 2 — PKI, mTLS ingest, enrollment
  - [x] Transport and identity unit/integration tests
  - [x] Bounded Docker lab transport/identity smoke
  - [x] Full CSR issuance/renewal acceptance: real `CaIssuer` (rcgen) signs
    agent CSRs into SPIFFE-SAN client certs; lab-e2e proves enroll issuance,
    fail-closed renew probes (no client cert → 401, malformed CSR → 400,
    unenrolled-agent cert → 401), and daemon auto-renewal at 2/3 lifetime
    (TTL set on `casvc`; serial change + renewed cert verified over mTLS).
    Issuance is delegated to the internal `casvc` service over mTLS — the
    CA private key is not mounted on the internet-facing ingest.
- [~] Phase 3 — typed actions
  - [x] Inventory, diagnose, fetch, restart, patch-domain units
  - [x] Debian apt/Rocky dnf container planning smoke
  - [x] Scheduled inventory telemetry: daemon `--inventory-secs` pushes
    `agent_actions::inventory::collect()` to `POST /agent/inventory` on the
    mTLS ingest plane (identity bound to client-cert SAN, no job required)
  - [x] Real apt/dnf patch and rollback acceptance: `apply_patch` verified
    end-to-end on VirtualBox Debian 12 (apt) and Rocky 9 (dnf, SELinux
    Enforcing); `rollback_patch` downgraded a real package on Debian 12 via
    snapshot.debian.org artifact source; mutating approvals via
    `keyctl forge-approval`. `patch_host` security scope hit a VM grub-pc
    environment failure (fail-closed, audited)
  - [x] Planted-fault diagnose acceptance: failed systemd unit planted on
    Debian 12; `diagnose_host` job succeeded and the evidence bundle reported
    the fault (verified on-host)
  - [~] VM snapshot/reboot acceptance: VirtualBox snapshot save + full
    `vagrant reload` power-cycle on Debian 12 — agent auto-started, mTLS
    reconnected with persisted cert, telemetry resumed. Rocky 9 reboot and
    end-to-end package downgrade remain
  - [x] Rocky SELinux enforcement acceptance: `apply_patch` (dnf) succeeded
    with SELinux Enforcing, no AVC denials
- [~] Phase 4 — API, RBAC, MCP, console, signer
  - [x] Axum HTTP/MCP/console routes
  - [x] Operator read UI + JSON read API: server-rendered `/ui` pages
    (dashboard/jobs/inventory/audit, zero JavaScript, `script-src 'none'`)
    and tenant-scoped `/api/*` endpoints; approval stays on the strict-CSP
    ceremony console. Agent inventory flows agent→ingest→api proxy
    (`GET /inventory` snapshot feed). SPA deferred — `/api/*` is the shared backend
  - [x] RBAC and job state machine
  - [x] PostgreSQL migrations and restart persistence smoke
  - [x] Tenant-scoped PostgreSQL live acceptance: a job persisted in PostgreSQL
    is readable only through its matching tenant (`tenant-a` 200,
    other-tenant 404); authenticated/request tenant mismatch is rejected (400)
  - [x] API-key and lab identity modes
  - [x] Generic OIDC/JWT validation and live RS256/JWKS smoke
  - [ ] SSO/OIDC production integration and tenant membership authority
  - [x] JWKS refresh/rekey support
    - [x] Periodic startup-configured JWKS refresh (`OIDC_JWKS_REFRESH_SECS`)
      via `api::jwks::spawn_jwks_refresh`; failed fetches retain the old key
      set (`jwks::tests::*`)
    - [x] Refresh update failure is explicit when the shared JWKS lock is
      poisoned (unit-tested by `jwks::tests::successful_refresh_reports_poisoned_lock`)
    - [x] Refresh/rekey live acceptance: `api-oidc` lab service (OIDC mode,
      MemoryStore) + `jwks` nginx serving a rekeyable `oidcstate` volume;
      `keyctl oidc-keygen`/`oidc-mint` produce real ES256 keys/JWKS/JWTs.
      lab-e2e proves missing/unknown-key/unknown-kid/tenant-mismatch → 401,
      valid JWT → 200, live rekey adoption, old-token rejection, and
      failed-refresh retention
  - [x] Internal signer API mTLS end-to-end compose acceptance: lab-init
    issues a signer server cert + API client cert from the lab CA; signer
    runs TLS 1.3 with required client auth; API uses `SIGNER_TLS_*`; lab-e2e
    proves plaintext refused, no-client-cert refused, wrong-CA refused, and
    real proposal→sign→dispatch flows work over mTLS
- [~] Phase 5 — WebAuthn approvals
  - [x] Domain/assertion verification paths and compromise drill units
  - [~] Real authenticator/console end-to-end acceptance
    - [x] Lab high-fidelity approval ceremony: mutating MCP proposal enters
      awaiting_approval, `keyctl forge-approval` produces and submits a realistic
      assertion, API signs and dispatches, and the envelope is verified on the
      enrolled agent mTLS queue
    - [ ] Physical authenticator/browser acceptance
  - [ ] Agent-side approval verification with real approver-set metadata
- [~] Phase 6 — hybrid metadata/audit
  - [x] Hybrid Ed25519/ML-DSA behavior in unit tests
  - [x] Hash-chained audit and signed checkpoints
  - [ ] Production ML-DSA-required configuration acceptance
- [~] Phase 7 — updates/WASM
  - [x] Signed targets, rollout, and canary unit logic
  - [x] Wasmtime sandbox with fuel and WASI preopens
  - [x] Artifact fetching: signed `TargetsMetadata.repository_base` +
    `agent::fetch::ArtifactFetcher` (HTTP/1.1 GET, no redirects, size cap,
    sha256/length pin verified). `tough` evaluated and rejected — TUF 1.0
    signature schemes cannot express hybrid Ed25519+ML-DSA-65 (see DECISIONS.md)
  - [x] Release publishing: `keyctl publish-target` hashes+copies the artifact
    into `{mirror}/targets/{kind}/{name}/{version}`, upserts it into signed
    `TargetsMetadata`, re-signs with `module-signer`, supports `--revoke`
  - [x] Bad-build canary halt/rollback lab acceptance
    - Agent daemon update loop (`agent::updater::ModuleUpdater`,
      `--targets-url`/`--update-secs`): fetches signed `targets.json` from the
      artifact mirror, verifies it under `module-signer`, evaluates module
      releases through the ring logic, fetches artifacts hash-pinned,
      health-checks them in wasmtime (`run` export), adopts only on success,
      and rolls back to the recorded previous version when the running
      version is revoked. Per-module state in `{state_dir}/modules/`.
    - Ingest `POST /agent/module-report` + control-plane-mTLS-gated
      `GET /module-stats` aggregate per-(agent,module,version) ok/fail
      counters for the canary error-rate halt decision.
    - `keyctl publish-target` gained `--canary-permille`/`--staged-permille`
      rollout-plan overrides; mirror outputs are written world-readable
      (0644/0755) since integrity is the signed pin, not file permissions.
    - lab-e2e proves live: ring shaping puts one agent in canary; stable
      v1.0.0 adopted fleet-wide; trapping v2.0.0 canary build fails the
      sandbox health check on the canary agent only (stable agent never
      evaluates it), error rate 1000‰ ≥ 20‰ halt threshold, signed revoke
      stops evaluation; good v3.0.0 canary adopted then revoked → rollback
      to 1.0.0.
    - Agent *binary* self-update (§11 Phase 7): `agent run` splits into a
      supervisor + `SAFE_ENDPOINT_AGENT_WORKER` child. The worker polls the
      same signed `targets.json` for `TargetKind::Agent` releases, fetches +
      pin-verifies + ELF-checks candidates, and stages `pending.json`; the
      supervisor re-verifies the hash, backs up `bin/active`→`bin/prev`,
      atomically swaps, and commits only if the new worker keeps a fresh
      heartbeat through the health window (`SAFE_ENDPOINT_HEALTH_SECS`,
      default 30 s). Failures retry to `MAX_ATTEMPTS` then restore `prev`
      and suppress the version; a revoked running version makes the worker
      request rollback (refused fail-closed when `bin/prev` is itself
      revoked or ring-ineligible). State lives in
      `{state_dir}/self-update/` and survives supervisor restarts.
      lab-e2e proves live: canary-only adoption, stable ring excluded,
      post-swap job execution, `/bin/false` bad build rolled back +
      suppressed, good 1.2.0 adopt, revoke → rollback to previous build.
- [x] Phase 8 — NVD/catalog
  - [x] Seed/catalog domain logic and unit tests
  - [x] HTTP NVD seed/catalog ingestion: `NVD_SEED_URL`/`PATCH_CATALOG_URL`
    startup fetch plus authenticated `POST /vuln/seed` and `POST /vuln/catalog`
    hot-swap endpoints gated by `vuln_data.edit` (16 MiB cap, full validation)
  - [x] End-to-end vulnerability to proposed patch flow: `/vuln/assess`
    returns per-candidate `apply_patch` proposals; HTTP test drives
    assess → propose → `awaiting_approval` (`vuln_assess_to_apply_patch_proposal_flow`)
- [~] Phase 9 — VM/TPM/Shirudo
  - [~] Ubuntu/Debian/Rocky VM acceptance topology (Ubuntu 24.04 + Debian 12
    + Rocky 9 guests verified; .deb install on Ubuntu 24.04)
  - [~] Snapshot/reboot/rollback acceptance (Debian 12 + Rocky 9 + Ubuntu
    24.04 power-cycle verified; dnf downgrade still needs artifact source)
  - [x] TPM KeyStore (agent identity; vTPM 2.0 verified — see Packaging
    section above)
  - [ ] Real Shirudo enforcement/attestation
- [ ] Phase 10 — external review
  - [ ] External security review
  - [ ] Critical/high findings triaged
  - [x] Threat model published/updated (`docs/THREAT_MODEL.md`, matches spec §3)

## Security/acceptance gates

- [~] Transport & identity
  - [x] Wrong CA, missing trust bundle, missing/wrong client cert, and TLS 1.2 tests
  - [~] X25519MLKEM768 handshake assertion
  - [x] Enrollment single-use/re-enrollment unit and lab checks
- [~] Jobs
  - [x] Envelope/agent acceptance and replay units
  - [x] Approval, AI approver, self-approval, compromised-control-plane units
  - [~] End-to-end control-plane/agent/DB acceptance drill
    - [x] Lab read-only MCP proposal signs and dispatches through API → signer →
      ingest to an enrolled agent (decoded envelope payload verified over mTLS)
    - [x] Lab mutating MCP proposal, human approval, signer, and ingest dispatch
      - [x] Agent result and verified hybrid-signed audit-chain upload observed via
        control-plane-mTLS ingest read endpoints
      - [x] Durable ingest result/audit persistence drill — `--database-url`
        Postgres backend (`ingest_state` table; `--state-dir` JSON snapshot
        retained for tests) covering the enrollment store, serial counter,
        job queue, results, audit heads/entries, and inventory; lab e2e
        restarts ingest mid-run and verifies mTLS auth, results, audit
        entries, and chain continuation all survive Postgres
      - [x] Ingest HTTP stack + job acks — hand-rolled server replaced by
        axum/hyper (TLS 1.3 mTLS, 10s header-read + 30s request timeouts,
        4 MiB body cap); jobs stay queued until the agent's result report
        acks them (at-least-once — a dropped response or restart can no
        longer lose a job); enqueue requires a parseable JobBody so every
        queued job is acknowledgeable
      - [x] Lab compromised-control-plane drill: a signer-produced mutating envelope
        with no approvals was dispatched directly to ingest and agent result was
        recorded as refused
      - [x] Admin control path — API routes `POST /api/admin/enrollment-tokens`
        (RBAC `tokens.create`, tenant-scoped), `GET /api/admin/agents`,
        `POST /api/admin/agents/revoke` proxy to ingest's control-plane mTLS
        listener; revocation immediately refuses auth/dispatch/renew and
        purges the agent's pending queue. Lab e2e: unauth/AI/cross-tenant
        refusals, token→enroll→revoke→"gets nothing" kill switch
      - [x] Live trust/policy refresh (§6.3) — agent `--trust-url`/`--trust-secs`
        polls signed root/policy/approver docs, verifies under current trust,
        adopts only strictly-newer versions (root via `accept_root_update`),
        persists applied docs under `{state_dir}/trust/`, hot-swaps processor
        material and rebuilds rollout updaters. Lab e2e proves adoption,
        replayed-doc downgrade rejection, and wrong-key forgery rejection
- [~] Actions
  - [~] Diagnose planted fault: one failed-unit fault verified on Debian 12;
    remaining `lab/faults/` scenarios not yet authored
  - [x] apt/dnf patch success: `apply_patch` upgraded real packages on
    Debian 12 (apt) and Rocky 9 (dnf, SELinux Enforcing)
  - [x] Failed-health rollback restores prior state and exact changes:
    diff-based rollback downgraded `distro-info-data` u7→u5 for real on
    Debian 12 via a snapshot.debian.org artifact source; stock repos lack
    superseded versions so production needs a mirror/snapshot repo/keepcache
  - [x] Canary bad-build halt/rollback (see Phase 7 entry above)
- [~] Audit
  - [x] Ingest detects deleting/editing an agent audit entry — `POST
    /agent/audit` re-verifies seq/prev_hash linkage and hybrid signatures
    against the enrollment-bound identity key before storing; agent daemon
    uploads entries each poll with a persisted cursor
  - [ ] Every job attributed end-to-end
  - [x] Idle agent RSS < 20 MB: ~7.5 MB VmRSS on Debian 12 VM, ~7.6 MB on
    Rocky 9 VM (real VirtualBox guests, systemd services)

## Infrastructure blockers

- [ ] Hyper-V/alternate-provider reboot acceptance; elevated terminal unavailable
  in the current session
- [x] VirtualBox Ubuntu 24.04 reboot SSH acceptance: repeated `vagrant reload`
  passed after direct `ssh.service` provisioning and pinned host port 2202;
  Debian 12 and Rocky 9 reboot verified
- [x] Debian 12/Rocky 9 reboot acceptance: full power-cycle `vagrant reload`
  on both — agent auto-start, mTLS reconnect, telemetry resumed; apt
  end-to-end downgrade proven (dnf downgrade needs an artifact source)

- [~] Docker full-stack resource profile/CI acceptance
  - [~] Core Docker lab resource profile documented; launcher validates
    Docker memory and CI runs the bounded compose stack + lab-e2e

## Recently verified

- [x] PostgreSQL 17 migrations and job read after API restart
- [x] Tenant-bound MCP/console routes
- [x] API-key registry validation and RBAC provisioning
- [x] Local RS256 JWKS OIDC smoke
- [x] API↔signer mTLS certificate enforcement
- [x] Rocky/Debian VM provisioning and snapshot restore smoke

## Packaging (review step 7)

- [x] Root `README.md` (problem, architecture, quickstart, repo map) and
  `LICENSE-MIT` / `LICENSE-APACHE` (workspace declares MIT OR Apache-2.0)
- [x] `safe-endpoint-agent` .deb: all seven binaries, six hardened systemd
  units, env-file config, `postinst` system user — `packaging/` +
  `docs/PACKAGING.md`; units pass `systemd-analyze verify`
- [x] Backup/restore + monitoring runbooks (`docs/RUNBOOKS.md`)
- [x] Install the .deb on a real Debian-family host: Ubuntu 24.04 VM —
  postinst/user/units verified, agent enrolled over mTLS, executed a
  dispatched job, live trust refresh worked (caught + fixed postinst
  ownership bug and wrong-port env example)
- [x] Key protection (review step 5, agent side): `crypto::tpm::TpmKeyStore`
  seals the 64-byte hybrid identity seed into a TPM 2.0 sealed-data object
  under a deterministic Owner-hierarchy SRK; verified end-to-end on a
  VirtualBox vTPM 2.0 Ubuntu 24.04 guest (seal → unseal → stable agent_id →
  enroll → systemd daemon). `.deb` agent builds with `tpm-keystore`;
  `AGENT_KEY_BACKEND=auto|file|tpm`. Server-side role keys remain files —
  HSM/KMS evaluation blocked on ML-DSA support — see RUNBOOKS.md
  "Key protection status and roadmap"

## Resume handoff — December 19, 2026

- CI lint/lab-up and CodeQL pass on commit `90d250d`
  (`fix(vm): stabilize Ubuntu reboot SSH`).
- CSR issuance/renewal acceptance completed: `CaIssuer` (rcgen) signs agent
  CSRs; lab-e2e proves enroll issuance, fail-closed renew probes, and daemon
  auto-renewal at 2/3 lifetime via casvc `--cert-ttl-secs 300` (bounded lab
  passed locally; CI `lab-up` job runs the same stack).
- Remaining Hyper-V/alternate-provider reboot acceptance requires elevated
  terminal privileges.
