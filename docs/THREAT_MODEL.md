# Threat Model

This document matches `REBUILD_SPEC.md` §3 and is authoritative for v1.

## Product boundary

A root agent on Linux hosts executes only typed, permissioned actions. It connects outbound to a control plane over mTLS. The control plane is **untrusted for mutations**.

## Adversaries

1. **Network attacker**: on-path, can obtain a publicly trusted cert for our hostname.
2. **Compromised control plane**: full control of API servers and database (and potentially the job signer key material if separately compromised).
3. **Leaked enrollment token**: attacker holds a valid, unexpired token.
4. **Malicious/confused AI agent**: valid MCP credentials within tenant RBAC scope.
5. **Malicious insider**: console access but no approver authenticator.
6. **Future quantum adversary**: records traffic now for later decryption.

## Trust assumptions

- Offline root keys (2-of-3 threshold, hybrid) are not compromised.
- Approver authenticators (passkeys/security keys) remain in owners' control.
- The endpoint OS is not already root-compromised before enrollment.
- The agent's local trust bundle and policy bundle are authentic at install time (delivered via a trusted provisioning channel).

## Security properties (enforced)

- **P1** Private PKI only; no public CAs; fail closed on missing trust material.
- **P2** TLS 1.3 only, mutual auth, hybrid PQ KEX (`X25519MLKEM768`) preferred.
- **P3** Jobs are signed, agent-bound, time-limited, single-use (job_id + nonce).
- **P4** Mutating jobs require human WebAuthn approval verified by the agent.
- **P5** No online server alone can authorize mutations (separate signer; approver keys on authenticators).
- **P6** Trust anchors/role keys rotate via signed metadata, never env vars.
- **P7** Agent identity is a host-generated keypair; ID derived from public key; no re-claim without admin reset.
- **P8** Agent-signed, hash-chained audit log; server checkpoints signed.
- **P9** Code/modules run only if signed under module-signing role (TUF metadata).
- **P10** No shell action, no arbitrary file read, no kernel driver in v1.

## What each adversary can do

| Adversary | Can do | Cannot do |
|---|---|---|
| (1) Network | DoS, observe metadata | MITM (private root + pin + mTLS), forge jobs/approvals |
| (2) Control plane | DoS, withhold jobs, read telemetry, run read-only jobs it can sign | Run mutations without a human WebAuthn assertion bound to the exact payload/origin/rpId |
| (3) Leaked token | Enroll a new agent identity until token expires/used | Re-enroll/overwrite an existing agent ID; authorize mutations |
| (4) Malicious AI | Propose jobs, run read-only diagnostics within RBAC | Approve any job (RBAC + agent-side WebAuthn verification) |
| (5) Insider | Propose/operate console within role | Produce a valid WebAuthn approval without authenticator |
| (6) Quantum recorder | Record ciphertext | Decrypt hybrid-KEM-protected sessions (harvest-now-decrypt-later mitigated) |

## Residual risks (accepted for v1)

- A root-compromised endpoint before enrollment is out of scope.
- A compromised control plane can deny service and can execute read-only actions if it also controls the job signer.
- A compromised job signer plus control plane can sign read-only jobs but still cannot satisfy agent-side human approval checks for mutations.
- Kernel/runtime vulnerabilities in the agent host, wasmtime, or crypto libraries.
- Availability of offline root key holders during emergency rotation.
- WebAuthn origin/rpId binding depends on correct tenant configuration in signed approver-set metadata.
- Lab Docker environment does not validate kernel-level snapshot/reboot/SELinux behavior; VM validation required before v1 done.

## Security-relevant invariants

- Agent refuses on missing/unparseable trust material (fail closed).
- Agent telemetry pushes (`/agent/inventory`) are bound to the verified client-cert SAN; the body cannot name another agent.
- Agent verifies envelope signatures before parsing trusted fields.
- Agent binds jobs to `agent_id`, `tenant_id`, time window, and replay set.
- Agent verifies WebAuthn approvals locally against signed approver set.
- `requested_by` / `on_behalf_of` cannot self-approve.
- Enrollment tokens are random, hashed at rest, single-use, expiring, and cannot overwrite an existing agent ID.
- No default/fixed signing keys in release builds.
