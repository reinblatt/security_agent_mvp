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

## Incident: suspected control-plane compromise

1. Assume API/DB/signer host may be hostile; do not trust console approval state.
2. Agents will continue to refuse mutating jobs without valid human WebAuthn approvals bound to exact payload.
3. Disable job signing / isolate signer; rotate job-signer key and publish new root metadata.
4. Rotate TLS CA/server certs if ingress compromised.
5. Review audit logs and signed checkpoints for divergence; preserve append-only stores.
6. Reissue approver-set/policy metadata only from offline trusted process.
7. Re-enroll agents only with fresh tokens after containment.
