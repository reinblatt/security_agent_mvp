# External Security Review — Reviewer Guide

Purpose: give an external reviewer everything needed to audit the system
without tribal knowledge. Read in this order: `README.md` →
`docs/THREAT_MODEL.md` → this file → `docs/STATUS.md` (evidence log).

## What to review

The security claim under test: **the control plane is untrusted for
mutations**. Even with full compromise of the API, its database, and the
job signer, an attacker cannot make an endpoint run a mutating action
without a human WebAuthn assertion verified *on the agent* against a
signed approver set.

Highest-value review targets, in order:

1. `crates/agent/src/acceptance.rs` — the ordered acceptance pipeline
   (envelope signature → binding → replay → policy → approval). Every
   refusal path should fail closed.
2. `crates/crypto/src/lib.rs` — `verify_webauthn_assertion` /
   `verify_webauthn_approval`: rpIdHash, UP/UV flags, challenge, origin,
   signature binding. Check for any way to smuggle an assertion for a
   different payload/origin.
3. `crates/ingest/src/` — mTLS peer-SAN extraction and injection
   (`server.rs`), enrollment/renew policy, revocation, jobs-until-ack.
4. `crates/trust/` + `crates/keyctl/` — signed-metadata verification,
   rollback protection (`accept_root_update`), `approver-add` ceremony.
5. `crates/agent-actions/` — typed actions only; confirm no shell escape
   (P10).

## Reproduce the evidence

```sh
cargo test --workspace            # unit + integration suites
cargo clippy --workspace --all-targets -- -D warnings
powershell lab/scripts/run-lab.ps1   # full compose lab + e2e (needs Docker)
```

The lab e2e (`lab/scripts/lab-e2e.sh`) exercises: PKI enrollment over
mTLS, forged-envelope refusal, compromised-control-plane drill (mutating
envelope with no approvals → agent refuses), admin token/revoke paths,
signed trust/policy refresh with downgrade/forgery rejection, Postgres
persistence, job-until-ack, audit-chain verification, checkpoints.

Manual ceremony (real authenticator, ~10 min): see STATUS.md console
note — register via `/console`, `keyctl approver-add`, publish signed
approver set, approve a mutating job in a browser.

## Verified security properties (claim → evidence)

| Claim | Evidence |
|---|---|
| Mutations need human WebAuthn verified on-agent | acceptance.rs + live Windows Hello approval (STATUS.md) |
| Compromised control plane can't mutate | lab-e2e compromised-plane drill; signer-held approval checks |
| Revoked agent gets nothing | admin revoke → auth/dispatch/renew refused + queue purge |
| No job loss on restart/dropped response | jobs-until-ack + Postgres `ingest_state` (lab restart drill) |
| Trust/policy rollback & forgery rejected | trustrefresh adoption rules + e2e replay/wrong-key probes |
| Audit tamper-evidence | agent hash-chained signed log; ingest re-verifies; ckptsvc checkpoints |
| Agent identity unexportable (vTPM) | TpmKeyStore seal/unseal on VirtualBox vTPM 2.0 |
| CA key off internet-facing ingest | casvc mTLS service; SAN-pinned `/issue` |

## Known limitations / accepted residuals

- Server-side role keys are still files; HSM/KMS can't hold hybrid
  ML-DSA keys today (roadmap in RUNBOOKS.md).
- WebAuthn tested with a platform authenticator (Windows Hello); a
  roaming FIDO2 key is untested.
- Ingest persists full state JSON per mutation — O(state) writes;
  normalized schema is future hardening. PG writer doesn't reconnect on
  DB outage (restart required).
- `deploy_upatch` action name is a longstanding proto typo kept for
  compatibility.
- Lab coverage gaps: dnf downgrade (no artifact source), Hyper-V
  provider, Shirudo enforcement, roaming-key WebAuthn.
- Root-compromised endpoint before enrollment is out of scope
  (THREAT_MODEL.md).

## Suggested focus questions for the reviewer

- Can any path reach job execution without `verify_approvals` passing?
- Can a replayed/rebound assertion (different job, tenant, env, origin)
  satisfy `verify_webauthn_assertion`?
- Can trust-doc downgrade/forgery slip past `accept_root_update` or the
  strictly-newer adoption rule?
- Can ingest be tricked into issuing certs/jobs for the wrong identity
  (SAN confusion, renewal races, revocation TOCTOU)?
- Are there unbounded parses/allocations on network-facing paths
  (inventory depth/node caps added post-CodeQL; audit for siblings)?
