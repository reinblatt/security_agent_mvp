# Safe Endpoint Agent

A security-focused endpoint agent and control plane for Linux hosts. It lets an
organization run a small set of **typed, permissioned actions** on remote
machines — inventory, diagnostics, service restarts, patching — without ever
exposing a shell, and without letting the control plane authorize changes on
its own.

## The problem

Remote endpoint management usually means one of two bad options:

- **An RMM/SSH-style agent** that accepts commands from the server. Whoever
  compromises the server (or its credentials) owns every endpoint.
- **Manual work** by operators, which doesn't scale and leaves no audit trail.

Safe Endpoint Agent takes a different position: **the control plane is
untrusted for mutations**. Even a fully compromised API/database/job-signer
cannot patch a host unless a human approver with a hardware security key
(WebAuthn/passkey) signs off on that exact action, verified locally by the
agent. Read-only diagnostics remain available to automated operators.

## How it works

```
 operator / AI agent                control plane (untrusted)              endpoint
 ┌──────────────┐   propose job    ┌─────────────────────┐   mTLS 1.3     ┌──────────────┐
 │ console /AI  │ ───────────────▶ │ api ──► signer      │ ◀─────────────▶ │ agent        │
 │ (RBAC)       │                  │ ingest ──► casvc     │  (SPIFFE SAN)  │ (per-host)   │
 └──────┬───────┘                  │      ──► ckptsvc     │                └──────┬───────┘
        │ human approval           │      └─ Postgres      │                       │ verifies
        ▼ (WebAuthn/passkey)       └─────────────────────┘                       ▼
   approver-set (signed) ◀──────────────── signed trust/policy ◀────── trust/policy/approvers
```

- **Enrollment**: an admin mints a single-use, expiring enrollment token via
  the API. The agent generates a host-bound identity keypair, proves possession
  of the token, and receives a private-CA client certificate (SPIFFE SAN) from
  `casvc`. No shared secrets; no public CAs.
- **Job execution**: the API proposes jobs; the `signer` service signs exact
  payload bytes with a **hybrid Ed25519 + ML-DSA-65** signature (post-quantum).
  The agent verifies the signature, agent/tenant binding, time window, replay
  set, policy versions, and — for mutating actions — a WebAuthn approval bound
  to the exact job body, before doing anything.
- **Audit**: every action is recorded in a hash-chained, agent-signed,
  append-only log. `ckptsvc` periodically signs Merkle-root checkpoints per
  tenant so the audit trail can be verified offline (`keyctl
  checkpoint-verify`).
- **Updates**: modules and the agent binary itself ship as hash-pinned,
  role-signed releases staged through canary → staged → stable rings with
  automatic rollback on failure or revocation — the fleet-wide kill switch.
- **Trust distribution**: root metadata, policy, and the approver set are
  signed documents the agent polls and adopts only when strictly newer —
  approver or signer removal needs no per-host updates.

## What it deliberately does not do (v1)

- No shell action, no arbitrary file read, no kernel driver.
- No public-CA trust; private PKI only, fail closed.
- WASM modules and a staged self-update exist but ship disabled-by-default
  paths are still hardening; Debian/Ubuntu only (Rocky deferred until `dnf`
  rollback is proven).

## Repository layout

| Path | Contents |
|---|---|
| `crates/proto` | Wire types, canonical bytes, signing/approval challenges |
| `crates/crypto` | Hybrid Ed25519+ML-DSA signatures, WebAuthn verifier, `KeyStore` seam |
| `crates/trust` | Threshold-signed metadata, approver sets, policy, audit checkpoints |
| `crates/pki` | Private CA, CSR issuance, SPIFFE identity |
| `crates/casvc` | CA signing service (holds the CA key, mTLS + SAN-gated) |
| `crates/ingest` | Agent-facing mTLS service: enroll/renew/jobs/audit/inventory |
| `crates/signer` | Job-envelope signing service |
| `crates/ckptsvc` | Audit-checkpoint signing service |
| `crates/api` | Operator console API + MCP tools + admin paths |
| `crates/agent` | Endpoint daemon: verify → execute → audit |
| `crates/agent-actions` | Typed actions: inventory, diagnose, restart, patch, fetch |
| `crates/keyctl` | Offline key/metadata tooling (`checkpoint-verify`, publish, …) |
| `crates/console` | Browser approval console (Rust→WASM + JS) |
| `lab/` | Docker Compose lab + end-to-end test runner |
| `docs/` | Threat model, runbooks, decisions, status, checklist |

## Quickstart

The fastest way to see the whole system is the Docker lab — it builds all
services, runs the enrollment/dispatch/approval/audit flows, and executes a
full end-to-end test suite:

```powershell
# Windows
.\lab\scripts\run-lab.ps1
```

See [`lab/README.md`](lab/README.md) for host requirements and what the e2e
covers.

For real deployments see [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) (root key
ceremony, rotations, revocation, incident response) and
[`docs/STATUS.md`](docs/STATUS.md) for exactly what is implemented and verified.
External reviewers should start at [`docs/EXTERNAL_REVIEW.md`](docs/EXTERNAL_REVIEW.md).

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Rust ≥ 1.86. Supply-chain gates: `cargo deny check`, `cargo audit`.

## License

MIT OR Apache-2.0 — see `LICENSE-MIT` and `LICENSE-APACHE`.
