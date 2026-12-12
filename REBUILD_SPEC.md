# Safe Endpoint Agent — Rebuild Specification

*Version 1.0 · December 2026 · Status: authoritative build spec*

This document is everything needed to rebuild the Safe Endpoint Agent and its control plane from an empty repository. It is written so a human team or a coding agent (e.g. Claude Code) can work through it phase by phase. Where a library version or feature flag is named, verify it against the current release before pinning; crate feature names in the rustls / reqwest / axum-server ecosystem change between point releases.

---

## 1. Product in one paragraph

A tiny, auditable root agent for Linux servers that lets AI agents and humans do real IT work through **typed, permissioned actions** — never a raw shell. The agent connects outbound to a multi-tenant control plane. Read-only actions run freely; every mutating action needs an explicit human approval **that the agent itself verifies cryptographically**. The headline guarantee:

> **A fully compromised control plane cannot make an agent perform a mutating action that no human approved.**

## 2. Non-negotiable security properties

| # | Property | Enforced by |
|---|----------|-------------|
| P1 | Agents trust only our private PKI; no public CAs, fail closed | Agent TLS config with a single private root + SPKI pin |
| P2 | Transport is TLS 1.3 only, mutual, with hybrid post-quantum key exchange | rustls + aws-lc-rs, `X25519MLKEM768` preferred |
| P3 | Every job is signed, bound to one agent, time-limited, and single-use | Signed envelope; agent checks `agent_id`, `expires_at`, nonce |
| P4 | Mutating jobs carry a human approver's own signature (WebAuthn) | Agent verifies assertion against a signed approver set |
| P5 | No online server holds a key that can authorize mutations alone | Job signer is a separate service; approver keys live on humans' authenticators |
| P6 | All trust anchors and key sets are rotated via signed metadata, never env vars | Threshold-signed root metadata (TUF-style) |
| P7 | Agent identity is a keypair generated on the host; identity cannot be re-claimed | CSR enrollment, single-use tokens, ID derived from public key |
| P8 | Every action is attributed and tamper-evident | Agent-signed, hash-chained audit log + signed server checkpoints |
| P9 | Code and modules run only if signed under the module-signing role | TUF metadata + WASM sandbox |
| P10 | No shell action, no arbitrary file read, no kernel driver in v1 | Typed action set + local allowlists |

**Explicit non-goals for v1:** Windows/macOS, EDR detection, arbitrary command execution, AI features inside the product.

## 3. Threat model summary

**Adversaries considered**

1. Network attacker (on-path, can obtain a publicly trusted cert for our hostname).
2. Attacker with full control of the control-plane API servers and database.
3. Attacker holding a leaked enrollment token.
4. Malicious or confused AI agent with valid MCP credentials.
5. Malicious insider with console access but no approver authenticator.
6. Future quantum adversary recording traffic today ("harvest now, decrypt later").

**Trust assumptions**

- The offline root keys (threshold) are not compromised.
- Approver authenticators (passkeys / security keys) are in the hands of their owners.
- The endpoint OS is not already root-compromised before enrollment.

**What each adversary can still do (accepted residual risk)**

- (2) can deny service, withhold jobs, read telemetry, and run *read-only* actions it signs with the job signer if it also compromises the signer. It cannot run mutations.
- (4) can propose actions and run read-only diagnostics within its RBAC scope.
- (6) gains nothing from recorded traffic once hybrid KEM is in place.

Maintain the full threat model in `docs/THREAT_MODEL.md` and keep its assumptions consistent with this section. **The control plane is untrusted for mutations.** There is no TLS-terminating reverse proxy.

## 4. Architecture

```
                ┌──────────────── Humans ─────────────────┐
                │  Console (WASM)  +  passkey/security key │
                └───────────────┬─────────────────────────┘
                                │ HTTPS (SSO + WebAuthn)
 AI agents ── MCP over HTTPS ──►│
                                ▼
 ┌───────────────────────── Control plane (untrusted for mutations) ─────────────┐
 │  api (axum)        RBAC, jobs, approvals, inventory, NVD, catalog, MCP tools  │
 │  ingest (axum)     mTLS agent endpoint, L4 only, no proxy                      │
 │  db                Postgres (prod) / SQLite (lab)                              │
 └───────┬──────────────────────────────────────────────────────────┬────────────┘
         │ internal mTLS                                            │
         ▼                                                          │
 ┌──────────────┐  signs job envelopes (read-only authority,        │
 │  signer      │  plus binding of human approvals)                 │
 └──────────────┘                                                   │
                                                                    ▼
                          outbound mTLS 1.3 + X25519MLKEM768 ◄── Agents (Linux)
                                                                 - verify envelope
 Offline (air-gapped):                                           - verify approval
  root keys (2-of-3, hybrid)  ──signs──► trust metadata          - local policy
  module signing key          ──signs──► module/agent targets    - WASM modules
```

**Planes**

- **Ingest plane:** the only thing agents talk to. Stateless, terminates mTLS itself. In cloud, front it with an L4 (TCP passthrough) load balancer only.
- **API/console plane:** humans and AI callers. Never reachable by agents.
- **Signer:** separate process/container with its own key, reachable only from the API over internal mTLS. Holds the job-signing key (HSM/KMS-backed in production). It signs envelopes; it does not decide approvals.
- **Offline:** root and module-signing keys. Never on a networked machine in production.

**Tenancy:** every row and every key is scoped by `tenant_id`. Design for **cells** (independent stacks holding a subset of tenants) even if the lab runs one cell.

## 5. Repository layout

```
/
├── Cargo.toml                 # workspace
├── crates/
│   ├── proto/                 # wire types, envelope, canonical bytes, sig verify (no I/O)
│   ├── crypto/                # hybrid sign/verify, KEM config, key storage trait
│   ├── trust/                 # root/role metadata (TUF-style), approver set, policy bundle
│   ├── agent/                 # endpoint binary
│   ├── agent-actions/         # diagnose, patch, rollback, restart, fetch_file, upatch
│   ├── ingest/                # mTLS agent-facing server
│   ├── api/                   # human/AI-facing server, RBAC, jobs, MCP
│   ├── signer/                # job envelope signing service
│   ├── console/               # WASM console (cdylib)
│   ├── pki/                   # CA/intermediate/server/agent cert tooling (replaces certgen)
│   ├── keyctl/                # offline root ceremony, metadata signing, rotation
│   └── test-runner/           # acceptance suite against the Docker lab
├── lab/
│   ├── compose.yml
│   ├── images/{debian12,ubuntu2404,rocky9}/Dockerfile
│   └── faults/                # planted faults for diagnose/rollback hosts
├── docs/
│   ├── THREAT_MODEL.md
│   ├── KEY_CEREMONY.md
│   └── RUNBOOKS.md
└── .github/workflows/ci.yml
```

Rule: `proto`, `crypto`, `trust` contain all security-relevant parsing and verification, have no network or filesystem I/O, and get the heaviest unit and fuzz testing. Agent and servers depend on them; never re-implement verification elsewhere.

## 6. Cryptography

### 6.1 Algorithms

| Use | Algorithm (v1) | Notes |
|-----|----------------|-------|
| TLS key exchange | `X25519MLKEM768` (hybrid), fallback `X25519` only in lab | ML-KEM = FIPS 203 |
| TLS certificates | ECDSA P-256 or Ed25519 | PQ X.509 later; auth is not harvest-now-decrypt-later exposed |
| Job / metadata / audit signatures | **Hybrid: Ed25519 + ML-DSA-65**, both must verify | ML-DSA = FIPS 204. Ship Ed25519-only in phase 1, add ML-DSA in phase 6 without a format change |
| Root of trust & module signing | Hybrid Ed25519 + ML-DSA-65; consider SLH-DSA (FIPS 205) for the root | Hash-based is the conservative long-lived anchor |
| Human approvals | WebAuthn assertion (ES256 or EdDSA) | Upgrade path when PQ authenticators exist |
| Hashing | SHA-256 (SHA-384 acceptable) | |
| Password storage (break-glass only) | Argon2id | SSO + WebAuthn is the primary login |

### 6.2 Libraries

- TLS: `rustls` 0.23.x with the `aws-lc-rs` provider, TLS 1.3 only, **no `tls12` feature**. Verify that `X25519MLKEM768` is first in the provider's `kx_groups` (recent rustls enables it by default with aws-lc-rs; there is also a `prefer-post-quantum` feature in some releases).
- Signatures: `aws-lc-rs` (Ed25519, ECDSA, ML-DSA where exposed) or RustCrypto `ed25519-dalek` + `ml-dsa`. Wrap both behind `crypto::Signer` / `crypto::Verifier` traits.
- WebAuthn verification: `webauthn-rs` on the API; a minimal, audited verifier in `crypto` for the agent (it only needs: parse authenticatorData, check rpIdHash and flags, verify signature over `authData || SHA256(clientDataJSON)`).
- HTTP client: `reqwest` built with `use_preconfigured_tls(rustls::ClientConfig)` so the agent controls roots, pins and KEM groups. Alternatively `hyper` + `hyper-rustls` directly.
- Server: `axum` with `axum-server`'s rustls integration configured from an explicit `rustls::ServerConfig` (no provider auto-selection).
- TUF: `tough` (AWS) for module/agent update metadata.
- WASM runtime: `wasmtime` with WASI capabilities granted explicitly per module.
- TPM (later): `tss-esapi` behind `crypto::KeyStore`.

### 6.3 Key hierarchy

```
Offline ROOT (2-of-3, hybrid)                       rotates: yearly / on compromise
 ├── tls-ca           intermediate CA for ingest server + agent client certs
 ├── job-signer       online, in signer service (HSM/KMS in prod)       rotates: 90 days
 ├── module-signer    offline-ish, signs TUF targets for agent + WASM    rotates: yearly
 ├── approver-set     signed list of human approver WebAuthn keys + roles
 ├── policy           signed per-tenant/env policy bundles (allowlists)
 └── audit-checkpoint online, signs hourly audit checkpoints
```

- Every signed artifact names `key_id = hex(SHA-256(public_key))[..16]` per algorithm.
- The **root metadata** lists each role's public keys and threshold, has a version number and an expiry, and is signed by the threshold of root keys. Agents ship with the initial root baked into the binary and accept a new root only if it is signed by a threshold of the *current* root (TUF rotation rules).
- Agents never read trusted keys from environment variables. Lab-only override requires a compile-time feature `lab-keys` that is absent from release builds.

## 7. PKI and transport

### 7.1 Certificates

- `pki` tool creates: offline root CA → online intermediate (`tls-ca`) → server cert for ingest, and issues agent client certs from CSRs.
- Server cert lifetime 30 days, auto-renewed. Agent client cert lifetime 7 days, renewed at 2/3 of life.
- Agent client cert SAN: `URI:spiffe://<trust-domain>/tenant/<tenant_id>/agent/<agent_id>`. Ingest derives identity **only** from this SAN.

### 7.2 Agent TLS client

```rust
// Pseudocode — crates/agent/src/transport.rs
let provider = rustls::crypto::aws_lc_rs::default_provider();
assert!(provider.kx_groups[0].name() == NamedGroup::X25519MLKEM768);

let mut roots = rustls::RootCertStore::empty();
roots.add(trust::embedded_tls_root())?;              // private CA only, fail closed

let verifier = PinnedVerifier::new(                    // WebPkiServerVerifier + SPKI pin set
    WebPkiServerVerifier::builder_with_provider(roots.into(), provider.clone().into()).build()?,
    trust::current().tls_spki_pins(),                 // primary + backup pins from signed metadata
);

let config = rustls::ClientConfig::builder_with_provider(provider.into())
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .dangerous().with_custom_certificate_verifier(Arc::new(verifier))
    .with_client_cert_resolver(keystore.client_cert_resolver());

let http = reqwest::Client::builder()
    .use_preconfigured_tls(config)
    .https_only(true)
    .timeout(Duration::from_secs(30))
    .build()?;
```

Requirements:

- Missing or unparsable trust material → agent exits non-zero. Never continue with defaults.
- Pin check: the presented chain must contain a certificate whose SPKI SHA-256 is in the pin set (pin the intermediate and the root; keep a backup pin for a not-yet-deployed intermediate).
- The agent never listens on any port.

### 7.3 Ingest TLS server

- `ServerConfig` with TLS 1.3 only, aws-lc-rs provider, `WebPkiClientVerifier` rooted at `tls-ca`, client auth **required** on every route except `/enroll`. `/enroll` is served on a separate listener (or SNI name) that does not require a client cert but does require a one-time token.
- Reject connections negotiating a non-hybrid group in production (log and metric).

## 8. Enrollment and agent identity

1. An admin creates an enrollment token: random 32 bytes, stored as SHA-256 hash, fields `tenant_id`, `env`, `max_uses` (default 1), `expires_at` (default 24h), `created_by`.
2. Agent on first start generates its identity keypair via `KeyStore` (file with 0600 + root ownership in lab; TPM-sealed in production).
3. `agent_id = base32(SHA-256(identity_public_key))[..26]`. The agent does not choose its ID.
4. Agent sends `POST /enroll` with: token, CSR, host facts (hostname, OS, machine-id hash).
5. Ingest checks token (constant-time hash compare, unexpired, uses remaining), **refuses if `agent_id` already exists**, decrements uses, issues the client cert, records `tenant_id/env/role` from the token (never from the request), and returns: client cert chain + the current signed trust metadata bundle.
6. The enrollment token is deleted from the agent's disk after success.
7. Re-enrollment of an existing ID requires an admin "reset agent" action, which revokes the old cert serial and writes an audit event.
8. Renewal: `POST /agent/renew` over mTLS with a new CSR for the same key (or a rotated key with proof of possession of the old one).

## 9. Jobs

### 9.1 Envelope (wire format)

Never sign re-serialized JSON. Sign exact bytes and ship them as base64.

```json
{
  "envelope_version": 1,
  "payload": "<base64 of canonical JobBody bytes>",
  "signatures": [
    {"role": "job-signer", "alg": "ed25519", "key_id": "…", "sig": "<base64>"},
    {"role": "job-signer", "alg": "ml-dsa-65", "key_id": "…", "sig": "<base64>"}
  ],
  "approvals": [
    {
      "approver_id": "alice@tenant",
      "key_id": "…",
      "authenticator_data": "<base64url>",
      "client_data_json": "<base64url>",
      "signature": "<base64url>"
    }
  ]
}
```

Signed message = `b"safe-endpoint/job/v1\n" || payload_bytes`.

### 9.2 JobBody

```rust
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobBody {
    pub job_id: String,            // 128-bit random, hex
    pub nonce: String,             // 128-bit random, hex
    pub tenant_id: String,
    pub agent_id: String,
    pub action: Action,            // enum, not a string
    pub params: ActionParams,      // typed per action, deny_unknown_fields
    pub issued_at: i64,            // unix seconds, integers only
    pub expires_at: i64,           // issued_at + ≤ 900
    pub requested_by: Principal,   // { kind: Human|AiAgent|System, id }
    pub on_behalf_of: Option<String>,
    pub policy_version: u64,       // must be ≥ agent's current policy version
    pub trust_version: u64,        // root metadata version the signer used
}
```

- No floats anywhere in signed structures.
- `serde_json` with a struct (fixed field order) produces the bytes once, on the signer; the agent verifies before parsing.

### 9.3 Approval binding (mutating actions)

- Console computes `challenge = SHA-256(b"safe-endpoint/approve/v1\n" || payload_bytes)` and calls `navigator.credentials.get()` with that challenge and `userVerification: "required"`.
- API verifies the assertion (for its own state machine), stores it, and asks the signer to sign the envelope; the approval objects are attached unmodified.
- The **agent** independently verifies each approval:
  1. `approver_id`/`key_id` present in the current signed **approver-set** with a role allowed to approve this `action` in this `env`.
  2. `clientDataJSON.type == "webauthn.get"`, `challenge` equals the recomputed hash, `origin` equals the tenant's configured console origin.
  3. `authenticatorData.rpIdHash == SHA-256(rp_id)`; flags UP and UV set.
  4. Signature valid over `authenticatorData || SHA-256(clientDataJSON)`.
  5. Approver principal ≠ `requested_by` (separation of duties).
  6. Number of valid distinct approvers ≥ policy threshold (default 1; production patching may require 2).

### 9.4 Agent-side acceptance checks (in order; first failure refuses)

1. Envelope signatures valid for role `job-signer` under the current trust metadata (all configured algorithms must verify).
2. `agent_id` == own ID; `tenant_id` == own tenant.
3. `now - 120 ≤ issued_at` and `now ≤ expires_at` and `expires_at - issued_at ≤ 900`.
4. `job_id` and `nonce` not in the persisted seen-set (keep entries until `expires_at + 120`).
5. `policy_version` ≥ local; `trust_version` known.
6. Action allowed by the local signed policy bundle for this agent's env/role.
7. If action is mutating: approval checks in §9.3 pass.
8. Action-specific parameter validation (allowlists, safe tokens).

Every refusal is written to the audit log with a machine-readable reason: `bad_signature`, `wrong_agent`, `wrong_tenant`, `expired`, `not_yet_valid`, `replay`, `policy_denied`, `approval_missing`, `approval_invalid`, `self_approval`, `param_invalid`.

### 9.5 State machine (control plane)

`proposed → awaiting_approval → approved → dispatched → running → {succeeded | failed | rolled_back | refused | expired}`

Read-only actions skip straight from `proposed` to `approved`. Expired envelopes are never re-signed with new times silently; a new job ID is created and logged.

## 10. Actions (v1)

| Action | Mutating | Notes |
|--------|----------|-------|
| `diagnose_host(symptom?)` | No | Structured evidence bundle; see §10.2 |
| `fetch_file(path)` | No | Path must match the signed policy allowlist; size cap 1 MiB; no symlink traversal (`openat2` with `RESOLVE_NO_SYMLINKS` or canonicalize + prefix check) |
| `inventory()` | No | Packages, OS, kernel, listening ports, users, services |
| `vuln_assess()` | No | Agent returns package inventory; matching is server-side (§12.3) |
| `patch_host(scope, window)` | Yes | §10.1 |
| `apply_patch(cve_id, packages)` | Yes | Specific packages; same engine as `patch_host` |
| `rollback_patch(snapshot_id)` | Yes | Snapshot ID must reference an agent-owned snapshot record |
| `restart_service(name)` | Yes | Name must be in the policy allowlist |
| `deploy_upatch(manifest)` | Yes | Manifest must be signed by `module-signer`; caller-supplied manifests are never trusted |

### 10.1 Patch with automatic rollback

1. **Pre-checks:** free disk/inodes thresholds, no pending reboot (unless allowed), package manager lock free, services in the health set currently healthy.
2. **Snapshot:** LVM / Btrfs / ZFS snapshot if available; always record package list with versions and copies of changed config files (`/etc` diff via package manager hooks).
3. **Apply:** `apt-get` (with `-o Dpkg::Options::=--force-confold`, noninteractive) or `dnf` with security-only scope. All arguments come from typed params, passed as argv (never through a shell).
4. **Health checks:** systemd unit states, expected listening ports, optional HTTP probe from policy.
5. **Rollback** on failure: restore snapshot, or downgrade packages to recorded versions and restore configs.
6. **Report:** packages changed (from/to), checks run, rollback performed, reboot required.
7. Prefer hot patches (`deploy_upatch`) when the catalog says one exists and no reboot is required.

### 10.2 Diagnose bundle (schema sketch)

```json
{
  "collected_at": 0,
  "services": {"failed": [], "flapping": [], "recent_logs": {}},
  "resources": {"disk": [], "inodes": [], "memory": {}, "load": []},
  "recent_changes": {"packages": [], "configs": [], "users": [], "cron": [], "listening_ports": []},
  "symptom_hints": []
}
```

Collected in under 5 seconds; every collector has its own timeout and reports partial failure instead of failing the bundle.

## 11. Agent internals

- **Process:** single static binary (musl), target < 5 MB core, < 20 MB RSS idle, near-zero idle CPU.
- **Loop:** long-poll `GET /agent/jobs` (or a server-streamed connection) over mTLS, heartbeat every 30 s with jittered backoff, re-auth by cert renewal only — never silently re-enroll with a new identity.
- **Modules:** action implementations beyond the core are WASM modules fetched via TUF (`tough`) and run in `wasmtime` with only the WASI capabilities the policy grants. Core ships `diagnose`/`inventory` natively.
- **Self-update:** agent binary is a TUF target. Staged rollout rings (canary 1% → 10% → 100%) defined in signed metadata; automatic halt if the canary error rate exceeds threshold; keep previous binary and roll back on failed health check after restart.
- **systemd unit:** runs as root (patching requires it) but hardened: `ProtectHome=read-only`, `PrivateTmp=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes` (verify compatible with wasmtime; if not, run modules in a separate helper process), `SystemCallArchitectures=native`. Do not use `NoNewPrivileges=no` unless a documented action needs it.
- **Files:** `/etc/safe-endpoint/` (trust bundle, policy bundle, cert), `/var/lib/safe-endpoint/` (identity key, seen-set, snapshots, audit log), all `0600`/`0700` root.

## 12. Control plane

### 12.1 API and RBAC

- Principals: `Human` (SSO + WebAuthn), `AiAgent` (API key scoped to tenant + allowed tools, optionally `on_behalf_of` a human), `System`.
- Permissions are per tool and per env: `jobs.propose:<action>`, `jobs.approve:<action>:<env>`, `agents.reset`, `tokens.create`, `policy.edit`, etc.
- **AI agents can never hold `jobs.approve`.** Enforced in RBAC and, independently, by the agent (approvals must be WebAuthn from the approver set).

### 12.2 MCP-style tool interface

- HTTP endpoints: `GET /mcp/tools` (typed JSON Schemas), `POST /mcp/tools/<name>` → returns `job_id` and state; `GET /mcp/jobs/<id>`.
- Mutating tools return `awaiting_approval` and a console link; they never block on approval.
- All calls carry `requested_by`, `requester_type`, `on_behalf_of` and appear in the audit log.

### 12.3 Vulnerability data

- NVD CVE + CVSS data matched by CPE / package name+version from inventory; cached locally with a seed file so the lab works offline.
- A local curated **patch catalog** supplies patch availability, hot-patch availability, and reboot-required flags (NVD does not provide these).

### 12.4 Storage

- Postgres in production (row-level `tenant_id` on every table; per-tenant data encryption key in KMS for sensitive columns like evidence bundles). SQLite allowed in the lab.
- Migrations via `sqlx` or `refinery`, versioned and tested.

### 12.5 Console

- Rust → WASM, served from the API origin with a strict CSP (no inline script).
- Approval screen shows the **decoded JobBody** (agent, action, params, expiry) that the passkey will sign, so approvers sign what they see.

## 13. Audit

- **Agent log:** append-only JSON lines. Each entry: `seq`, `prev_hash`, `time`, `job_id`, `action`, `decision`, `reason`, `requested_by`, `on_behalf_of`, `approvers`, `result_digest`, and `sig` by the agent identity key over the entry with `prev_hash` chaining.
- Agent uploads entries with results; ingest verifies the chain and signature before storing.
- **Server checkpoints:** hourly, the `audit-checkpoint` key signs `(tenant_id, last_seq_per_agent, merkle_root)`. Publish checkpoints to an append-only store (object-lock bucket) so later tampering is detectable.
- Required attribution fields for every platform action: human requester, AI agent requester, on-behalf-of human, approver(s), agent, action, result.
- Retention configurable; default 400 days for audit, 90 days for raw telemetry.

## 14. Lab environment (Docker)

- `lab/compose.yml` services: `api`, `ingest`, `signer`, `db`, `mirror` (apt/dnf mirror or caching proxy), `agent-ubuntu-staging`, `agent-ubuntu-prod`, `agent-debian`, `agent-rocky`, `agent-diagnose`, `agent-rollback`, `test-runner`.
- Networks: `mgmt` (api, signer, db, test-runner), `agents` (ingest, agents, mirror). Agents cannot reach api, signer, or db.
- Ingest serves `https://localhost:9443` directly with its own TLS — **no proxy in front of it**.
- Lab keys are generated at `make lab-up` by `keyctl lab-init` into a git-ignored volume; nothing secret is committed, and no fixed test vectors are ever compiled into release builds.
- Known lab limitation: containers share the host kernel, so LVM/Btrfs/ZFS snapshots, reboots, and SELinux enforcement are simulated. Move patch/rollback validation to VMs (Ubuntu 24.04, Debian 12, Rocky 9 with systemd) once the core is stable.

## 15. Acceptance tests (test-runner)

Each must pass in CI against the lab before a phase is done.

**Transport & identity**

- [ ] Agent refuses a server cert from a different CA, including a cert from a "public" CA the test-runner creates and installs in the container's system store.
- [ ] Agent exits if its trust bundle is missing.
- [ ] Ingest rejects a client without a cert, and a client with a cert from another CA.
- [ ] Handshake uses `X25519MLKEM768` (assert via ingest metric/log).
- [ ] TLS 1.2-only client is rejected.
- [ ] Enrollment token is single-use; reuse fails; expired token fails.
- [ ] Re-enrolling an existing agent ID is refused without admin reset.

**Jobs**

- [ ] Unsigned envelope → `bad_signature`.
- [ ] Envelope signed by an unknown key (including the RFC 8032 test vector key) → `bad_signature`.
- [ ] Valid envelope for agent A delivered to agent B → `wrong_agent`.
- [ ] Expired envelope → `expired`; `expires_at - issued_at > 900` → refused.
- [ ] Replayed envelope (same `job_id` or `nonce`) → `replay`, including after an agent restart.
- [ ] Mutating job with no approval → `approval_missing`.
- [ ] Mutating job "approved" by an AI principal or by a key not in the approver set → `approval_invalid`.
- [ ] Requester approving own job → `self_approval`.
- [ ] **Compromised control plane drill:** test-runner writes directly to the DB to mark a mutating job approved and calls the signer; the agent refuses it.
- [ ] `restart_service` on a non-allowlisted service → `policy_denied`, audited.
- [ ] `fetch_file` outside the allowlist or via symlink → refused.

**Actions**

- [ ] `diagnose_host` on the diagnose host returns every planted fault.
- [ ] `patch_host` succeeds on apt and dnf hosts.
- [ ] Rollback host: update fails health check, rollback restores previous state and reports exact changes.
- [ ] Bad module/agent build is halted at the canary ring and rolled back.

**Audit**

- [ ] Deleting or editing an agent audit entry breaks chain verification at ingest.
- [ ] Every job has requester, on-behalf-of, approver(s), agent, action, result attributed.
- [ ] Idle agent RSS < 20 MB.

## 16. Build phases

| Phase | Scope | Exit criteria |
|-------|-------|---------------|
| 0 | Workspace, CI (`fmt`, `clippy -D warnings`, `test`, `cargo deny`, `cargo audit`), lab compose skeleton | CI green on empty crates |
| 1 | `proto` envelope + JobBody, Ed25519 signing, `trust` root metadata with embedded root, agent checks §9.4 steps 1–5 | Job acceptance tests (non-approval) pass |
| 2 | `pki`, mTLS ingest, pinned agent client, CSR enrollment, single-use tokens, aws-lc-rs + hybrid KEM | Transport & identity tests pass |
| 3 | Actions: inventory, diagnose, fetch_file, restart_service, patch/rollback on apt + dnf; signed policy bundles | Action tests pass |
| 4 | API, RBAC, MCP endpoints, console, separate signer service | AI propose → human sees job |
| 5 | WebAuthn approvals end to end, agent-side approval verification, approver-set metadata | All approval tests + compromised-control-plane drill pass |
| 6 | Hybrid ML-DSA on envelopes/metadata/audit; hash-chained audit + checkpoints | Audit tests pass; ML-DSA required in prod config |
| 7 | TUF module + agent updates, WASM sandbox, staged rollout + kill switch | Canary rollback test passes |
| 8 | NVD + catalog, vuln_assess, upatch via Shirudo adapter (signed manifests) | Vulnerability → proposed patch flow works |
| 9 | VM lab, TPM KeyStore, Shirudo real enforcement/attestation | Patch/rollback validated on real snapshots |
| 10 | External security review, publish threat model | Findings triaged; critical/high fixed |

## 17. Lessons from v0 (do not repeat)

These were found reviewing the first implementation. Each has a test in §15.

1. **Default signing keys reachable in deployed agents.** The installer did not ship the real public key, so agents fell back to the RFC 8032 test vector key, whose private seed is public. → Trust anchors are compiled in or come from signed metadata; no env defaults.
2. **Agent TLS trusted public CAs and failed open.** reqwest's bundled web PKI roots plus `add_root_certificate` meant any public cert for the hostname worked; a missing CA file only logged a warning. → Private root only, pinned, fail closed.
3. **Signed jobs not bound to agent or time.** Signature verified, but `agent_id`, expiry, and replay were not checked. → §9.4.
4. **Enrollment could overwrite an existing agent's token and key** (`ON CONFLICT DO UPDATE`). → Agent ID derived from its key; re-enrollment refused.
5. **Approval was a string signed by the control plane**, with the signing key in the API process. → Human WebAuthn signatures verified on the agent; separate signer.
6. **Bearer agent tokens and no client auth on the server.** → mTLS everywhere for agents.
7. **`ring` provider with TLS 1.2 enabled** prevented post-quantum key exchange. → aws-lc-rs, TLS 1.3 only, hybrid KEM.
8. **Signatures over re-serialized JSON with floats.** → Sign exact bytes; integers only.
9. **Rotation overlap keys read from env vars on the agent.** → Rotation via threshold-signed metadata.
10. **Threat model assumed a trusted control plane and a TLS-terminating proxy.** → Both assumptions removed.
11. **Agent systemd unit had no sandboxing (`NoNewPrivileges=no`).** → Hardened unit (§11).

## 18. Operational runbooks (to write in `docs/RUNBOOKS.md`)

- Root key ceremony (offline, 2-of-3, hybrid keys, metadata signing, backups).
- Rotating `job-signer`, `tls-ca`, `module-signer`, `audit-checkpoint`.
- Revoking an agent; revoking an approver (publish new approver-set).
- Emergency kill switch: publish metadata that disables a module/agent version fleet-wide.
- Incident: suspected control-plane compromise (what agents will and will not do; how to rotate the signer).

## 19. Definition of done for v1

- Every test in §15 passes in CI on the Docker lab, and patch/rollback tests also pass on VMs.
- Release builds contain no lab keys (CI check greps the binary for known test vectors).
- `docs/THREAT_MODEL.md` matches §3 and lists residual risks.
- External security review completed and published summary available to customers.
