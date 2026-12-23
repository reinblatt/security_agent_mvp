# Runbooks

Operational procedures for Safe Endpoint Agent. All key ceremonies involving root/module roles are offline.

## Root key ceremony (offline, 2-of-3)

1. Prepare three offline machines/media; generate hybrid root keys with `keyctl` (or HSM-backed equivalent in production).
2. Generate role keys (`tls-ca`, `job-signer`, `module-signer`, `approver-set`, `policy`, `audit-checkpoint`).
3. Compose `RootMetadata` (version 1, expiry, role thresholds/keys, TLS SPKI pins) and sign with >=2 root keys.
4. Verify with `trust` verification logic before distribution.
5. Store root key shares separately; record key IDs, fingerprints, and ceremony log.
6. Distribute only signed metadata and public cert material to online systems.

## Rotate `job-signer` (90 days)

1. Generate new hybrid job-signer key in signer/HSM.
2. Publish updated root metadata including new key (and overlap old key only if required by rollout window) signed by root threshold.
3. Roll signer to sign with new key; confirm agents accept via trust version.
4. Remove old key from metadata after overlap window; publish new root metadata.

## Rotate `tls-ca` / server / agent certs

1. Generate new intermediate CA offline; sign by root.
2. Add new intermediate SPKI pin to signed root metadata (keep backup pin).
3. Issue new ingest server cert (30d) and deploy.
4. Agents renew client certs at 2/3 lifetime over mTLS `/agent/renew`.
5. Remove old pin only after all agents have refreshed metadata.

## Rotate `module-signer`

1. Generate new hybrid module-signer key offline.
2. Update root metadata role keys (threshold-signed).
3. Sign new TUF targets with new key; keep old key only during staged overlap.
4. Revoke old key in metadata after rollout.

## Rotate `audit-checkpoint`

1. Generate new checkpoint key in controlled environment.
2. Update root metadata role entry.
3. Sign checkpoints with new key; verifiers accept based on metadata version.

## Revoke an agent

1. Admin triggers "reset agent" in API (audited).
2. Revoke agent client cert serial in CA/ingest revocation set.
3. Mark agent identity as reset; reject re-enrollment for same `agent_id` unless reset is explicit.
4. Agent must generate a new identity keypair to enroll again (new agent_id).

## Revoke an approver

1. Remove/disable approver in approver-set source.
2. Publish new signed approver-set metadata with incremented version.
3. Agents accept only approvals from current approver-set; old approvals for new jobs fail verification.

## Emergency kill switch (module/agent version)

1. Publish signed targets metadata marking affected release as `revoked` (or set rollout to halt).
2. Agents treat revoked target as rollback/deny per rollout policy.
3. Confirm fleet status via ingest telemetry and audit checkpoints.

## Backup and restore

What must be backed up, and how often:

| Data | Location | Notes |
|---|---|---|
| Ingest state | Postgres `ingest_state` | Full-state JSON snapshot; PITR or nightly dump suffices |
| API state | Postgres `safe_endpoint_api` | Jobs, grants, audit metadata |
| Private PKI + role keys | `/etc/safe-endpoint/pki`, `/etc/safe-endpoint/keys` | CA key, role seed files — **highest sensitivity**; encrypt at rest, restrict to offline/HSM where possible |
| Signed trust docs | `/etc/safe-endpoint/trust` | root/policy/approvers — also published to the mirror |
| Agent state | `/var/lib/safe-endpoint/agent` per host | Identity key, TLS cert, audit chain, replay set, adopted trust docs |
| Checkpoint publish dir | ckptsvc `--publish-dir` | Append-only; back up but NEVER modify or delete entries |

Restore: reinstall package → restore `/etc/safe-endpoint` → restore DB →
start services in dependency order (casvc → signer → ckptsvc → ingest → api
→ agent). Agent hosts restore their state dir before starting the unit; the
audit chain is verified on open and will refuse to start on tamper.

## Policy version currency

Job envelopes carry `policy_version`/`trust_version` stamps from the API
(`POLICY_VERSION`/`TRUST_VERSION` env, default 1). An agent refuses any job
whose `policy_version` is **lower** than its adopted policy version
(fail-closed). After publishing a new signed policy, bump `POLICY_VERSION`
on the API to match before dispatching — otherwise every job is refused
`policy_denied` fleet-wide. Verified live: an agent on policy v2 refused a
v1-stamped job and accepted the same job once the API stamped v2.

## Monitoring

- Liveness: `GET /healthz` on ingest (mTLS listener), signer, casvc, ckptsvc,
  api. Agents have no inbound port — alert on missing `/agent/inventory` and
  `/agent/module-report` heartbeats per enrolled agent.
- Audit: `checkpoint_versions` per tenant must advance every
  `INGEST_CHECKPOINT_SECS`; a stalled tenant means ckptsvc or ingest is down.
  Auditors fetch signed checkpoints from the mirror and verify with
  `keyctl checkpoint-verify`.
- Security signals: ingest logs enrollment/renew/dispatch refusals; repeated
  `bad_signature`/`replay` audit entries on an agent indicate probing or a
  stolen envelope; alert on admin revocations.
- Capacity: `pending_jobs` queue depth (jobs persist until agent ack),
  Postgres `ingest_state` row size growth.

## Key protection status and roadmap

Current state: role keys and the CA key are files on disk (`0600`,
service-user readable). The `crypto::KeyStore` trait is the seam for
protected agent identity storage; `FileKeyStore` is lab-only
(`lab-keystore` feature) and excluded from release builds.

Constraints for production key protection:

- The signature scheme is **hybrid Ed25519 + ML-DSA-65**. Most HSMs and
  cloud KMS offerings do not yet support ML-DSA, so an HSM cannot hold the
  full hybrid key directly. Options: (a) split custody — HSM/KMS holds
  Ed25519, ML-DSA share stays offline with threshold ceremony; (b) wait for
  PQ-capable HSM firmware; (c) software keys in a sealed/attested enclave.
- Offline root ceremonies (2-of-3) are already the documented procedure —
  keep root shares offline regardless of online-key protection.
- Agent identity: **implemented** — `crypto::tpm::TpmKeyStore`
  (`tpm-keystore` feature, Linux + TPM 2.0) seals the 64-byte hybrid seed
  into a TPM sealed-data object under a deterministic SRK; only the sealed
  blob persists on disk. The packaged agent builds with this feature and
  `AGENT_KEY_BACKEND=auto` selects it (see `docs/PACKAGING.md` for the
  systemd drop-in and `tss` group requirement). `FileKeyStore`
  (`lab-keystore`) remains for hosts without a TPM — protect
  `/var/lib/safe-endpoint/agent` with filesystem permissions and
  full-disk encryption there; a stolen state dir yields the identity key.
  PCR-bound sealing (measured-boot policy) is a documented extension —
  the blob format does not change.

## Incident: suspected control-plane compromise

1. Assume API/DB/signer host may be hostile; do not trust console approval state.
2. Agents will continue to refuse mutating jobs without valid human WebAuthn approvals bound to exact payload.
3. Disable job signing / isolate signer; rotate job-signer key and publish new root metadata.
4. Rotate TLS CA/server certs if ingress compromised.
5. Review audit logs and signed checkpoints for divergence; preserve append-only stores.
6. Reissue approver-set/policy metadata only from offline trusted process.
7. Re-enroll agents only with fresh tokens after containment.
