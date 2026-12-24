#!/usr/bin/env bash
set -euo pipefail

# End-to-end lab validation (runs as the `test-runner` service).
# Validates, over real TCP/TLS sockets on the Docker network:
# - private-CA TLS works for the enroll endpoint (wrong CA rejected)
# - mTLS agent route requires a client cert and accepts the enrolled cert
# - trust bundle + policy are signed/verified (keyctl/trust)
# - agent verify accepts a properly signed+human-approved envelope and refuses
#   a tampered / unapproved one (replay/approval invariants exercised by unit
#   tests; this confirms the real binaries/wiring).
#
# NOTE: this is a lab harness, not the production control plane.

LAB=/lab
INGEST_HOST="${INGEST_HOST:-ingest}"
ENROLL_PORT="${INGEST_ENROLL_PORT:-9443}"
MTLS_PORT="${INGEST_MTLS_PORT:-9444}"
API_URL="${API_URL:-http://api:8080}"

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

# Control-plane calls to ingest (/dispatch, /results, /audit, /inventory,
# /module-stats, /admin/restart) go over the mTLS listener with the
# control-plane client cert — ingest authorizes the SPIFFE SAN configured
# via --control-plane-san. There is no shared token.
ingest_cp() {
  # --retry-all-errors covers transient DNS/connect failures while the
  # durability drill has ingest mid-restart.
  curl -fsS --noproxy '*' --connect-timeout 5 \
    --retry 10 --retry-delay 1 --retry-all-errors \
    --cacert "$LAB/pki/ca.pem" \
    --cert "$LAB/control-plane/client.pem" \
    --key "$LAB/control-plane/client.key" \
    "$@"
}

echo "[e2e] verifying signed trust material..."
agent id --key "$LAB/agent/identity.json" >/dev/null || fail "agent identity missing"
# quick sanity: root/policy/approvers are valid JSON
jq -e '.payload' "$LAB/trust/root.json" >/dev/null || fail "root metadata missing"
jq -e '.payload' "$LAB/trust/policy.signed.json" >/dev/null || fail "policy missing"
jq -e '.payload' "$LAB/trust/approvers.signed.json" >/dev/null || fail "approvers missing"
pass "signed trust material present"

echo "[e2e] waiting for ingest DNS..."
for i in $(seq 1 60); do
  getent hosts "$INGEST_HOST" >/dev/null 2>&1 && break
  sleep 1
done
getent hosts "$INGEST_HOST" >/dev/null 2>&1 || fail "ingest DNS did not become available"

echo "[e2e] TLS negative: wrong CA must be rejected by a client that pins the real CA"
# Use openssl as a basic negative probe (server presents real cert; a client
# that trusts a different CA must fail). We build a throwaway wrong CA.
TMP=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$TMP/bad.key" -out "$TMP/bad.pem" -days 1 -nodes -subj "/CN=bad" >/dev/null 2>&1
set +e
curl --cacert "$TMP/bad.pem" --connect-timeout 5 --noproxy '*' -sS -o /dev/null "https://${INGEST_HOST}:${ENROLL_PORT}/" >/dev/null 2>&1
BAD_RC=$?
set -e
if [ $BAD_RC -eq 0 ]; then
  fail "wrong-CA client unexpectedly verified"
else
  pass "wrong CA rejected (enroll endpoint)"
fi

echo "[e2e] TLS: enroll endpoint serves TLS with our CA"
if curl --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' -sS -o /dev/null "https://${INGEST_HOST}:${ENROLL_PORT}/"; then
  pass "enroll endpoint TLS verified by private CA"
else
  curl --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' -v -o /dev/null "https://${INGEST_HOST}:${ENROLL_PORT}/" 2>&1 || true
  fail "enroll endpoint not verified by private CA"
fi

echo "[e2e] control-plane channel: mTLS-only, SAN-gated"
# /dispatch and the other control-plane routes exist only on the mTLS
# listener and only for the configured control-plane SPIFFE SAN.
set +e
# No client cert at all -> TLS handshake must fail.
curl --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' -sS -o /dev/null \
  "https://${INGEST_HOST}:${MTLS_PORT}/results" >/dev/null 2>&1
NOCP_RC=$?
# A valid agent cert is a valid mTLS client but not a control-plane identity.
AGENT_CODE=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/agent/client.pem" --key "$LAB/agent/client.key" \
  -o /dev/null -w '%{http_code}' "https://${INGEST_HOST}:${MTLS_PORT}/results" 2>/dev/null)
# The enroll listener no longer routes control-plane paths.
ENROLL_CODE=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' \
  -d '{"agent_id":"x","envelope":{"envelope_version":1,"payload":"e30=","signatures":[],"approvals":[]}}' "https://${INGEST_HOST}:${ENROLL_PORT}/dispatch" 2>/dev/null)
# The real control-plane identity works.
CP_CODE=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/control-plane/client.pem" --key "$LAB/control-plane/client.key" \
  -o /dev/null -w '%{http_code}' "https://${INGEST_HOST}:${MTLS_PORT}/results" 2>/dev/null)
set -e
[ $NOCP_RC -ne 0 ] && pass "control-plane route rejects missing client cert" \
  || fail "control-plane route accepted a certless client"
[ "$AGENT_CODE" = "404" ] && pass "agent cert cannot reach control-plane routes" \
  || fail "agent cert reached control-plane route (HTTP $AGENT_CODE)"
[ "$ENROLL_CODE" = "404" ] && pass "enroll listener no longer routes /dispatch" \
  || fail "enroll listener still routes /dispatch (HTTP $ENROLL_CODE)"
[ "$CP_CODE" = "200" ] && pass "control-plane cert reaches /results over mTLS" \
  || fail "control-plane cert rejected on /results (HTTP $CP_CODE)"

echo "[e2e] casvc: CA key off ingest, issuance mTLS + SAN-gated"
CA_HOST="${CA_HOST:-ca}"
CA_PORT="${CA_PORT:-9445}"
set +e
curl --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' -sS -o /dev/null \
  "https://${CA_HOST}:${CA_PORT}/healthz" >/dev/null 2>&1
CA_NO_CERT_RC=$?
CA_ISSUE_AGENT=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/agent/client.pem" --key "$LAB/agent/client.key" \
  -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' \
  -d '{"csr_pem":"","tenant_id":"t","agent_id":"a","serial":1}' \
  "https://${CA_HOST}:${CA_PORT}/issue" 2>/dev/null)
CA_ISSUE_CP=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/control-plane/client.pem" --key "$LAB/control-plane/client.key" \
  -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' \
  -d '{"csr_pem":"","tenant_id":"t","agent_id":"a","serial":1}' \
  "https://${CA_HOST}:${CA_PORT}/issue" 2>/dev/null)
CA_HEALTH=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/pki/ingest-ca-client.pem" --key "$LAB/pki/ingest-ca-client.key" \
  -o /dev/null -w '%{http_code}' "https://${CA_HOST}:${CA_PORT}/healthz" 2>/dev/null)
set -e
[ $CA_NO_CERT_RC -ne 0 ] && pass "casvc rejects missing client cert" \
  || fail "casvc accepted a certless client"
[ "$CA_ISSUE_AGENT" = "404" ] && pass "agent cert cannot call casvc /issue" \
  || fail "agent cert reached casvc /issue (HTTP $CA_ISSUE_AGENT)"
[ "$CA_ISSUE_CP" = "404" ] && pass "control-plane cert cannot call casvc /issue" \
  || fail "control-plane cert reached casvc /issue (HTTP $CA_ISSUE_CP)"
[ "$CA_HEALTH" = "200" ] && pass "ingest-ca-client identity reaches casvc" \
  || fail "ingest-ca-client rejected by casvc (HTTP $CA_HEALTH)"

echo "[e2e] mTLS: server must require client cert"
HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest -CAfile "$LAB/pki/ca.pem" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' && fail "mtls endpoint accepted no-client-cert request" || pass "mtls endpoint rejected/denied request without client cert"

echo "[e2e] mTLS: valid client cert is accepted (app-level identity binding)"
HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest -CAfile "$LAB/pki/ca.pem" -cert "$LAB/agent/client.pem" -key "$LAB/agent/client.key" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' && pass "mTLS client cert accepted; jobs route reachable" || { echo "$HTTP"; fail "mTLS client cert not accepted"; }

echo "[e2e] agent verify: refuse an unsigned/forged envelope (safety invariant)"
# Build a bogus envelope (signature not over a real signer key) and confirm the
# agent refuses it.
cat > "$TMP/bad-envelope.json" <<EOF
{"envelope_version":1,"payload":"$(printf '{"job_id":"00000000000000000000000000000001","nonce":"00000000000000000000000000000002","tenant_id":"tenant-a","agent_id":"X","action":"inventory","params":{},"issued_at":1,"expires_at":9999999999,"requested_by":{"kind":"human","id":"x"},"on_behalf_of":null,"policy_version":1,"trust_version":1}' | base64 -w0)","signatures":[{"role":"job-signer","alg":"ed25519","key_id":"deadbeefdeadbeef","sig":"$(printf x | base64 -w0)"}],"approvals":[]}
EOF
set +e
agent verify --key "$LAB/agent/identity.json" --trust "$LAB/trust/root.json" --policy "$LAB/trust/policy.signed.json" --approvers "$LAB/trust/approvers.signed.json" --env prod --envelope "$TMP/bad-envelope.json" --seen "$TMP/seen.json" --audit "$TMP/audit.log" --now 100 >"$TMP/out.txt" 2>&1
RC=$?
set -e
grep -q "refused" "$TMP/out.txt" && pass "forged/unsigned envelope refused by agent (rc=$RC)" || { cat "$TMP/out.txt"; fail "agent did not refuse forged envelope"; }

echo "[e2e] agent-enroll: real §8 enrollment produced a working client cert"
# The agent-enroll service runs `agent enroll` then `agent run`; its state
# lives on the enrollstate volume (mounted read-only here). Wait for the
# issued cert to appear, then prove it authenticates over mTLS.
ENROLL_STATE=/enrollstate
for i in $(seq 1 60); do
  [ -f "$ENROLL_STATE/client.pem" ] && [ -f "$ENROLL_STATE/identity.json" ] && break
  sleep 1
done
[ -f "$ENROLL_STATE/client.pem" ] || fail "agent-enroll did not produce a client cert"
ENROLL_AGENT_ID=$(agent id --key "$ENROLL_STATE/identity.json" | sed -n 's/^agent_id: //p')
[ -n "$ENROLL_AGENT_ID" ] || fail "could not derive enrolled agent_id"
# The issued cert's only SAN must be the SPIFFE URI for this agent.
openssl x509 -in "$ENROLL_STATE/client.pem" -noout -text 2>/dev/null | grep -q "URI:spiffe://safe-endpoint.local/tenant/tenant-a/agent/${ENROLL_AGENT_ID}" \
  && pass "enrolled cert carries correct SPIFFE SAN ($ENROLL_AGENT_ID)" \
  || fail "enrolled cert SAN mismatch"
HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest -CAfile "$LAB/pki/ca.pem" -cert "$ENROLL_STATE/client.pem" -key "$ENROLL_STATE/client.key" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' && pass "enrolled agent cert accepted over mTLS" || { echo "$HTTP"; fail "enrolled agent cert rejected by mtls endpoint"; }

echo "[e2e] renew: fail-closed probes on /agent/renew"
# Renewal probes use a throwaway CSR key — the spec allows key rotation, so
# the CSR key need not match the cert key.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$TMP/rn.key" -subj "/CN=renew-probe" -out "$TMP/rn.csr" >/dev/null 2>&1
RENEW_CSR=$(cat "$TMP/rn.csr")

# The enroll listener has no client-cert auth: renew must refuse outright.
set +e
RC=$(jq -n --arg csr "$RENEW_CSR" '{csr_pem:$csr}' \
  | curl -s -o "$TMP/renew-noauth.out" -w "%{http_code}" --cacert "$LAB/pki/ca.pem" \
      -X POST "https://${INGEST_HOST}:${ENROLL_PORT}/agent/renew" \
      -H "content-type: application/json" --data-binary @-)
set -e
[ "$RC" = "401" ] && pass "renew without client cert refused (HTTP $RC)" \
  || fail "renew without client cert got HTTP $RC: $(cat "$TMP/renew-noauth.out")"

# A malformed CSR over valid mTLS is refused and must not burn the cert.
set +e
RC=$(jq -n '{csr_pem:"not a csr"}' \
  | curl -s -o "$TMP/renew-bad.out" -w "%{http_code}" --cacert "$LAB/pki/ca.pem" \
      --cert "$ENROLL_STATE/client.pem" --key "$ENROLL_STATE/client.key" \
      -X POST "https://${INGEST_HOST}:${MTLS_PORT}/agent/renew" \
      -H "content-type: application/json" --data-binary @-)
set -e
[ "$RC" = "400" ] && pass "renew with malformed CSR refused (HTTP $RC)" \
  || fail "renew with malformed CSR got HTTP $RC: $(cat "$TMP/renew-bad.out")"
HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest -CAfile "$LAB/pki/ca.pem" -cert "$ENROLL_STATE/client.pem" -key "$ENROLL_STATE/client.key" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' && pass "existing cert still valid after refused renew" \
  || fail "existing cert stopped working after refused renew"

# A CA-signed cert for an agent that was never enrolled must be refused:
# renew identity comes from the SAN and only enrolled agents may renew.
cat > "$TMP/rogue.ext" <<EOF
subjectAltName=URI:spiffe://safe-endpoint.local/tenant/tenant-a/agent/ROGUE-AGENT
extendedKeyUsage=clientAuth
keyUsage=digitalSignature
EOF
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$TMP/rogue.key" -out "$TMP/rogue.csr" -subj "/CN=rogue" >/dev/null 2>&1
openssl x509 -req -in "$TMP/rogue.csr" -CA "$LAB/pki/ca.pem" -CAkey "$LAB/pki/ca.key" \
  -CAcreateserial -CAserial "$TMP/rogue.srl" -out "$TMP/rogue.pem" \
  -days 1 -sha256 -extfile "$TMP/rogue.ext" >/dev/null 2>&1
set +e
RC=$(jq -n --arg csr "$RENEW_CSR" '{csr_pem:$csr}' \
  | curl -s -o "$TMP/renew-rogue.out" -w "%{http_code}" --cacert "$LAB/pki/ca.pem" \
      --cert "$TMP/rogue.pem" --key "$TMP/rogue.key" \
      -X POST "https://${INGEST_HOST}:${MTLS_PORT}/agent/renew" \
      -H "content-type: application/json" --data-binary @-)
set -e
[ "$RC" = "401" ] && pass "renew for unenrolled agent refused (HTTP $RC)" \
  || fail "renew for unenrolled agent got HTTP $RC: $(cat "$TMP/renew-rogue.out")"

# The plaintext enrollment token must have been single-use: a second enroll
# with the same token must fail. A real CSR is required — issuance happens
# before the token is consumed, so a bad CSR would fail for the wrong reason.
# §8.3: agent_id must match the identity keys, so derive a fresh identity.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$TMP/re.key" -subj "/CN=re-enroll" -out "$TMP/re.csr" >/dev/null 2>&1
CSR_PEM=$(cat "$TMP/re.csr")
agent id --key "$TMP/re-id.json" > "$TMP/re-id.txt"
RE_AID=$(sed -n 's/^agent_id: //p' "$TMP/re-id.txt")
RE_ED=$(sed -n 's/^identity_ed25519: //p' "$TMP/re-id.txt")
RE_ML=$(sed -n 's/^identity_ml_dsa: //p' "$TMP/re-id.txt")
set +e
ENROLL_RC=$(jq -n --arg tok "$(cat "$LAB/ingest/enroll-agent-token")" --arg aid "$RE_AID" --arg csr "$CSR_PEM" \
    --arg ed "$RE_ED" --arg ml "$RE_ML" \
  '{token:$tok, agent_id:$aid, tenant_id:"tenant-a", csr_pem:$csr, hostname:"h", os:"linux", machine_id_hash:"m", identity_ed25519:$ed, identity_ml_dsa:$ml}' \
  | curl -s -o "$TMP/re-enroll.out" -w "%{http_code}" --cacert "$LAB/pki/ca.pem" \
      -X POST "https://${INGEST_HOST}:${ENROLL_PORT}/enroll" -H "content-type: application/json" --data-binary @-)
set -e
[ "$ENROLL_RC" != "200" ] && pass "enrollment token is single-use (re-enroll HTTP $ENROLL_RC)" || fail "enrollment token was reusable"

echo "[e2e] API health + MCP tools reachable on mgmt network"
curl -fsS "$API_URL/healthz" >/dev/null && pass "api /healthz ok" || fail "api /healthz failed"
curl -fsS "$API_URL/mcp/tools" | jq -e 'length > 0' >/dev/null && pass "api /mcp/tools returns tools" || fail "api /mcp/tools failed"

echo "[e2e] signer health reachable on mgmt network (mTLS, TLS 1.3)"
# The signer only listens with TLS + required client auth; plaintext must fail.
set +e
curl -fsS --connect-timeout 5 --noproxy '*' -o /dev/null "http://signer:8081/healthz" >/dev/null 2>&1
PLAIN_RC=$?
set -e
[ $PLAIN_RC -ne 0 ] && pass "signer refuses plaintext HTTP" || fail "signer answered plaintext HTTP"
curl -fsS --cacert "$LAB/pki/ca.pem" --cert "$LAB/pki/api-client.pem" --key "$LAB/pki/api-client.key" \
  "https://signer:8081/healthz" >/dev/null \
  && pass "signer /healthz ok over mTLS" || fail "signer /healthz failed over mTLS"
# No client cert -> handshake must fail; wrong CA -> verification must fail.
set +e
curl -fsS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' -o /dev/null \
  "https://signer:8081/healthz" >/dev/null 2>&1
NO_CERT_RC=$?
curl -fsS --cacert "$TMP/bad.pem" --cert "$LAB/pki/api-client.pem" --key "$LAB/pki/api-client.key" \
  --connect-timeout 5 --noproxy '*' -o /dev/null "https://signer:8081/healthz" >/dev/null 2>&1
BAD_CA_RC=$?
set -e
[ $NO_CERT_RC -ne 0 ] && pass "signer rejects request without client cert" || fail "signer accepted no-client-cert request"
[ $BAD_CA_RC -ne 0 ] && pass "signer rejects wrong-CA client" || fail "signer accepted wrong-CA client"

echo "[e2e] OIDC: Bearer JWT auth + JWKS refresh/rekey acceptance"
OIDC_API="http://api-oidc:8080"
for i in $(seq 1 30); do
  curl -fsS "$OIDC_API/healthz" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "$OIDC_API/healthz" >/dev/null || fail "api-oidc /healthz failed"

# lab-init seeds jwks.json only once per volume; a previous run's rekey step
# leaves k2 published. Reset the served set to k1 so the run is idempotent.
jq -n --argjson k "$(cat /lab/oidc/jwk-k1.json)" '{keys:[$k]}' > /oidcstate/jwks.json
sleep 3 # allow one JWKS refresh cycle to adopt k1

mint_jwt() { # key.pem kid preferred_username tenant kind -> ES256 JWT
  keyctl oidc-mint --key "$1" --kid "$2" --iss lab-oidc --aud lab-api \
    --user "$3" --tenant "$4" --kind "$5"
}
api_jobs_code() { # token -> http_code for the tenant-scoped read probe
  curl -s -o /dev/null -w "%{http_code}" --noproxy '*' \
    -H "x-safe-tenant: tenant-a" -H "Authorization: Bearer $1" \
    "$OIDC_API/api/jobs?tenant_id=tenant-a"
}

# Unauthenticated request is refused.
CODE=$(curl -s -o /dev/null -w "%{http_code}" --noproxy '*' \
  -H "x-safe-tenant: tenant-a" "$OIDC_API/api/jobs?tenant_id=tenant-a")
[ "$CODE" = "401" ] && pass "api-oidc refuses missing bearer token" || fail "api-oidc missing token got HTTP $CODE"

TOK_A=$(mint_jwt /lab/oidc/k1.pem lab-k1 alice tenant-a human)
[ "$(api_jobs_code "$TOK_A")" = "200" ] && pass "api-oidc accepts valid ES256 JWT" \
  || fail "api-oidc rejected valid JWT (HTTP $(api_jobs_code "$TOK_A"))"

# A JWT signed by a key not in the JWKS must fail even with a known kid.
keyctl oidc-keygen --key "$TMP/evil.pem" --kid lab-k1 > /dev/null
TOK_EVIL=$(mint_jwt "$TMP/evil.pem" lab-k1 alice tenant-a human)
[ "$(api_jobs_code "$TOK_EVIL")" = "401" ] && pass "api-oidc rejects JWT signed by unknown key" \
  || fail "api-oidc accepted JWT signed by unknown key"
# Unknown kid fails closed too.
TOK_KID=$(mint_jwt /lab/oidc/k1.pem lab-unknown alice tenant-a human)
[ "$(api_jobs_code "$TOK_KID")" = "401" ] && pass "api-oidc rejects JWT with unknown kid" \
  || fail "api-oidc accepted JWT with unknown kid"
# Tenant claim must match the x-safe-tenant header.
TOK_TENANT=$(mint_jwt /lab/oidc/k1.pem lab-k1 alice tenant-b human)
[ "$(api_jobs_code "$TOK_TENANT")" = "401" ] && pass "api-oidc rejects tenant claim mismatch" \
  || fail "api-oidc accepted tenant claim mismatch"

echo "[e2e] OIDC: JWKS rekey is picked up by periodic refresh"
# Rekey: publish a JWKS containing only the new key; the 2s refresh loop
# must swap the set, after which old-key tokens fail and new-key tokens pass.
keyctl oidc-keygen --key "$TMP/k2.pem" --kid lab-k2 > "$TMP/jwk-k2.json"
K2_JWK=$(cat "$TMP/jwk-k2.json")
jq -n --argjson k "$K2_JWK" '{keys:[$k]}' > /oidcstate/jwks.json
TOK_B=$(mint_jwt "$TMP/k2.pem" lab-k2 bob tenant-a human)
REFRESHED=""
for i in $(seq 1 20); do
  [ "$(api_jobs_code "$TOK_B")" = "200" ] && { REFRESHED=1; break; }
  sleep 1
done
[ -n "$REFRESHED" ] && pass "api-oidc accepted token signed by rekeyed JWKS" \
  || fail "api-oidc did not pick up rekeyed JWKS"
[ "$(api_jobs_code "$TOK_A")" = "401" ] && pass "pre-rekey token rejected after JWKS refresh" \
  || fail "pre-rekey token still accepted after JWKS refresh"

echo "[e2e] OIDC: failed JWKS refresh retains the last good key set"
printf 'this is not json\n' > /oidcstate/jwks.json
sleep 5
[ "$(api_jobs_code "$TOK_B")" = "200" ] && pass "api-oidc retained JWKS after failed refresh" \
  || fail "api-oidc lost JWKS after a failed refresh"
jq -n --argjson k "$K2_JWK" '{keys:[$k]}' > /oidcstate/jwks.json

echo "[e2e] API read-only proposal dispatches a signed envelope to ingest"
PROPOSE=$(curl -fsS \
  -H "x-safe-tenant: tenant-a" \
  -H 'x-safe-principal: {"kind":"ai_agent","id":"ai-lab"}' \
  -H "content-type: application/json" \
  -d "{\"tenant_id\":\"tenant-a\",\"agent_id\":\"${ENROLL_AGENT_ID}\",\"env\":\"prod\",\"params\":{},\"requested_by\":{\"kind\":\"ai_agent\",\"id\":\"ai-lab\"}}" \
  "$API_URL/mcp/tools/inventory")
JOB_ID=$(printf '%s' "$PROPOSE" | jq -r '.job_id')
JOB_STATE=$(printf '%s' "$PROPOSE" | jq -r '.state')
[ -n "$JOB_ID" ] && [ "$JOB_ID" != "null" ] || fail "read-only proposal did not return a job id"
[ "$JOB_STATE" = "dispatched" ] || fail "read-only proposal state=$JOB_STATE, expected dispatched"

pass "read-only job $JOB_ID accepted and dispatched to ingest"

echo "[e2e] mutating proposal uses a lab-forged human approval and dispatches"
MUT_PROPOSE=$(curl -fsS \
  -H "x-safe-tenant: tenant-a" \
  -H 'x-safe-principal: {"kind":"ai_agent","id":"ai-lab"}' \
  -H "content-type: application/json" \
  -d "{\"tenant_id\":\"tenant-a\",\"agent_id\":\"${ENROLL_AGENT_ID}\",\"env\":\"prod\",\"params\":{\"name\":\"nginx\"},\"requested_by\":{\"kind\":\"ai_agent\",\"id\":\"ai-lab\"}}" \
  "$API_URL/mcp/tools/restart_service")
MUT_JOB_ID=$(printf '%s' "$MUT_PROPOSE" | jq -r '.job_id')
[ "$(printf '%s' "$MUT_PROPOSE" | jq -r '.state')" = "awaiting_approval" ] \
  || fail "mutating job did not enter awaiting_approval"

# The approval console routes require an authenticated principal; in lab_auth
# mode the query-param fallback carries it (production uses proxy headers).
# Unauthenticated access must fail closed.
NOAUTH_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  "$API_URL/jobs/${MUT_JOB_ID}/challenge?tenant_id=tenant-a")
[ "$NOAUTH_CODE" = "401" ] && pass "approval challenge refuses unauthenticated caller" \
  || fail "approval challenge without principal got HTTP $NOAUTH_CODE"
NOAUTH_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  -H "content-type: application/json" -d '{"assertions":[]}' \
  "$API_URL/jobs/${MUT_JOB_ID}/approve?tenant_id=tenant-a")
[ "$NOAUTH_CODE" = "401" ] && pass "job approve refuses unauthenticated caller" \
  || fail "job approve without principal got HTTP $NOAUTH_CODE"
APPROVER_PRINCIPAL=$(jq -rn '{kind:"human",id:"alice"}' | jq -sRr @uri)
curl -fsS "$API_URL/jobs/${MUT_JOB_ID}/challenge?tenant_id=tenant-a&principal=${APPROVER_PRINCIPAL}" > "$TMP/challenge.json"
jq -e '.job_body' "$TMP/challenge.json" >/dev/null || fail "approval challenge missing job_body"
jq '.job_body' "$TMP/challenge.json" > "$TMP/job-body.json"
keyctl forge-approval \
  --key "$LAB/trust/keys/approver-0.json" \
  --set "$LAB/trust/approvers.signed.json" \
  --approver-id alice \
  --job "$TMP/job-body.json" \
  --out "$TMP/approval.json" >/dev/null

jq -n --slurpfile approval "$TMP/approval.json" \
  '{assertions:$approval}' > "$TMP/approve-request.json"
APPROVED=$(curl -fsS \
  -H "content-type: application/json" \
  --data-binary @"$TMP/approve-request.json" \
  "$API_URL/jobs/${MUT_JOB_ID}/approve?tenant_id=tenant-a&principal=${APPROVER_PRINCIPAL}")
[ "$(printf '%s' "$APPROVED" | jq -r '.state // empty' 2>/dev/null)" = "" ] && { echo "$APPROVED"; fail "approval request failed"; }
[ "$(printf '%s' "$APPROVED" | jq -r '.state')" = "dispatched" ] \
  || fail "approved mutating job did not dispatch"

pass "approved mutating job $MUT_JOB_ID accepted and dispatched to ingest"

echo "[e2e] agent result and signed audit upload are available from ingest"
for i in $(seq 1 30); do
  RESULTS=$(ingest_cp \
    "https://${INGEST_HOST}:${MTLS_PORT}/results")
  if printf '%s' "$RESULTS" | jq -e --arg id "$MUT_JOB_ID" 'any(.[]; .job_id == $id)' >/dev/null 2>&1; then
    pass "agent result recorded for mutating job $MUT_JOB_ID"
    break
  fi
  sleep 1
done
printf '%s' "$RESULTS" | jq -e --arg id "$MUT_JOB_ID" 'any(.[]; .job_id == $id)' >/dev/null \
  || fail "agent result missing for mutating job $MUT_JOB_ID"

for i in $(seq 1 30); do
  AUDIT=$(ingest_cp \
    -H "x-agent-id: $ENROLL_AGENT_ID" \
    "https://${INGEST_HOST}:${MTLS_PORT}/audit")
  if printf '%s' "$AUDIT" | jq -e 'length > 0' >/dev/null 2>&1; then
    pass "ingest verified signed audit entries for $ENROLL_AGENT_ID"
    break
  fi
  sleep 1
done
printf '%s' "$AUDIT" | jq -e 'length > 0' >/dev/null \
  || fail "no verified audit entries stored for $ENROLL_AGENT_ID"

echo "[e2e] compromised control plane cannot force an unapproved mutation"
COMP_PROPOSE=$(curl -fsS \
  -H "x-safe-tenant: tenant-a" \
  -H 'x-safe-principal: {"kind":"ai_agent","id":"ai-lab"}' \
  -H "content-type: application/json" \
  -d "{\"tenant_id\":\"tenant-a\",\"agent_id\":\"${ENROLL_AGENT_ID}\",\"env\":\"prod\",\"params\":{\"name\":\"nginx\"},\"requested_by\":{\"kind\":\"ai_agent\",\"id\":\"ai-lab\"}}" \
  "$API_URL/mcp/tools/restart_service")
COMP_JOB_ID=$(printf '%s' "$COMP_PROPOSE" | jq -r '.job_id')
# An authenticated console user (insider) can read the challenge/job body but
# cannot mint WebAuthn assertions — the drill signs an approval-less envelope.
curl -fsS "$API_URL/jobs/${COMP_JOB_ID}/challenge?tenant_id=tenant-a&principal=${APPROVER_PRINCIPAL}" > "$TMP/comp-challenge.json"
jq '{body:.job_body, approvals:[]}' "$TMP/comp-challenge.json" > "$TMP/comp-sign-request.json"
curl -fsS --cacert "$LAB/pki/ca.pem" \
  --cert "$LAB/pki/api-client.pem" --key "$LAB/pki/api-client.key" \
  -H "content-type: application/json" --data-binary @"$TMP/comp-sign-request.json" \
  "https://signer:8081/sign" > "$TMP/comp-envelope.json"
jq -n --arg agent "$ENROLL_AGENT_ID" --slurpfile envelope "$TMP/comp-envelope.json" \
  '{agent_id:$agent,envelope:$envelope[0]}' > "$TMP/comp-dispatch.json"
ingest_cp \
  -H "content-type: application/json" \
  --data-binary @"$TMP/comp-dispatch.json" \
  "https://${INGEST_HOST}:${MTLS_PORT}/dispatch" >/dev/null

for i in $(seq 1 30); do
  RESULTS=$(ingest_cp \
    "https://${INGEST_HOST}:${MTLS_PORT}/results")
  if printf '%s' "$RESULTS" | jq -e --arg id "$COMP_JOB_ID" \
    'any(.[]; .job_id == $id and .decision == "refused")' >/dev/null 2>&1; then
    pass "compromised control plane unapproved mutation was refused ($COMP_JOB_ID)"
    break
  fi
  sleep 1
done
printf '%s' "$RESULTS" | jq -e --arg id "$COMP_JOB_ID" \
  'any(.[]; .job_id == $id and .decision == "refused")' >/dev/null \
  || fail "unapproved mutation was not refused ($COMP_JOB_ID)"

echo "[e2e] cert renewal: agent daemon auto-renews at 2/3 lifetime"
# Lab ingest issues 300s agent certs (--agent-cert-ttl-secs), so the daemon
# renews over mTLS roughly 100s after issuance and atomically replaces
# client.pem. A changed serial proves the full renew -> persist ->
# rebuild-client path ran against the real listener.
OLD_SERIAL=$(openssl x509 -in "$ENROLL_STATE/client.pem" -noout -serial | cut -d= -f2)
NEW_SERIAL=""
for i in $(seq 1 90); do
  NEW_SERIAL=$(openssl x509 -in "$ENROLL_STATE/client.pem" -noout -serial 2>/dev/null | cut -d= -f2 || true)
  if [ -n "$NEW_SERIAL" ] && [ "$NEW_SERIAL" != "$OLD_SERIAL" ]; then
    break
  fi
  sleep 3
done
[ -n "$NEW_SERIAL" ] && [ "$NEW_SERIAL" != "$OLD_SERIAL" ] \
  && pass "agent cert auto-renewed ($OLD_SERIAL -> $NEW_SERIAL)" \
  || fail "agent cert was not renewed within timeout (serial=$NEW_SERIAL)"
openssl x509 -in "$ENROLL_STATE/client.pem" -noout -text 2>/dev/null \
  | grep -q "URI:spiffe://safe-endpoint.local/tenant/tenant-a/agent/${ENROLL_AGENT_ID}" \
  && pass "renewed cert carries correct SPIFFE SAN" \
  || fail "renewed cert SAN mismatch"
HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest -CAfile "$LAB/pki/ca.pem" -cert "$ENROLL_STATE/client.pem" -key "$ENROLL_STATE/client.key" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' && pass "renewed agent cert accepted over mTLS" \
  || { echo "$HTTP"; fail "renewed agent cert rejected by mtls endpoint"; }

echo "[e2e] canary rollout: bad module build halted at canary ring, then rollback"
# §11 Phase 7 live acceptance. Two daemons run in the lab: the pre-enrolled
# bootstrap agent (agentstate volume) and the freshly enrolled agent
# (enrollstate). Their rollout rings are deterministic functions of
# agent_id, so we compute each bucket and shape the signed rollout plan to
# put exactly one agent in the canary ring (equal buckets -> both canary,
# stable-ring assertions skipped).
BOOT_AGENT_ID=$(cat "$LAB/agent/agent-id")
BOOT_STATE=/agentstate
bucket_of() { printf '%s' "$1" | sha256sum | cut -c1-4; }
B_BOOT=$((16#$(bucket_of "$BOOT_AGENT_ID") % 1000))
B_ENROLL=$((16#$(bucket_of "$ENROLL_AGENT_ID") % 1000))
CANARY_STATES=""; STABLE_STATES=""; CANARY_ID=""; STABLE_ID=""
if [ "$B_BOOT" -eq "$B_ENROLL" ]; then
  CANARY_PERM=1000; STAGED_PERM=1000
  CANARY_STATES="$BOOT_STATE $ENROLL_STATE"; CANARY_ID="$BOOT_AGENT_ID $ENROLL_AGENT_ID"
else
  LO=$(( B_BOOT < B_ENROLL ? B_BOOT : B_ENROLL ))
  HI=$(( B_BOOT < B_ENROLL ? B_ENROLL : B_BOOT ))
  CANARY_PERM=$((LO + 1)); STAGED_PERM=$HI
  if [ "$B_BOOT" -lt "$B_ENROLL" ]; then
    CANARY_STATES=$BOOT_STATE; STABLE_STATES=$ENROLL_STATE
    CANARY_ID=$BOOT_AGENT_ID; STABLE_ID=$ENROLL_AGENT_ID
  else
    CANARY_STATES=$ENROLL_STATE; STABLE_STATES=$BOOT_STATE
    CANARY_ID=$ENROLL_AGENT_ID; STABLE_ID=$BOOT_AGENT_ID
  fi
fi
pass "rollout plan shaped: canary_permille=$CANARY_PERM staged_permille=$STAGED_PERM (canary: $CANARY_ID${STABLE_ID:+, stable: $STABLE_ID})"

MS_KEY=/lab/trust/keys/module-signer.json
cat > "$TMP/good.wat" <<'EOF'
(module (func (export "run") nop))
EOF
cat > "$TMP/bad.wat" <<'EOF'
(module (func (export "run") unreachable))
EOF

# v1.0.0 stable ring: every agent adopts it (fetch + pin verify + sandbox
# health check must all pass before the version is recorded).
keyctl publish-target --key "$MS_KEY" --artifact "$TMP/good.wat" \
  --kind module --name labmod --version 1.0.0 --ring stable \
  --repository-base http://mirror \
  --canary-permille "$CANARY_PERM" --staged-permille "$STAGED_PERM" \
  --out-dir /targets >/dev/null
mod_current() { jq -r '.current // empty' "$1/modules/labmod.json" 2>/dev/null; }
for d in $CANARY_STATES $STABLE_STATES; do
  ok=0
  for i in $(seq 1 90); do
    [ "$(mod_current "$d")" = "1.0.0" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "agent at $d did not adopt module labmod 1.0.0"
done
pass "all agents adopted labmod 1.0.0 via signed targets + mirror fetch"

# v2.0.0 canary ring, bad build: compiles and passes the sha256 pin but its
# `run` export traps — the sandbox health check must refuse adoption.
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --artifact "$TMP/bad.wat" --kind module --name labmod --version 2.0.0 \
  --ring canary --out-dir /targets >/dev/null

stats_for() { # agent_id version -> "total failures"
  ingest_cp \
    "https://${INGEST_HOST}:${MTLS_PORT}/module-stats" \
  | jq -r --arg a "$1" --arg v "$2" \
    '[.[] | select(.agent_id==$a and .name=="labmod" and .version==$v)] | .[0] | if . == null then "0 0" else "\(.total) \(.failures)" end'
}
for aid in $CANARY_ID; do
  ok=0
  for i in $(seq 1 60); do
    read -r _ FAIL <<< "$(stats_for "$aid" 2.0.0)"
    [ "${FAIL:-0}" -ge 3 ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "canary agent $aid did not report labmod 2.0.0 health-check failures"
done
pass "canary agent(s) report labmod 2.0.0 sandbox health-check failures"
for d in $CANARY_STATES; do
  [ "$(mod_current "$d")" = "1.0.0" ] \
    || fail "bad build was adopted at $d (current=$(mod_current "$d"))"
done
pass "bad build never adopted — canary agents stayed on 1.0.0"
if [ -n "$STABLE_STATES" ]; then
  read -r ST_TOT ST_FAIL <<< "$(stats_for "$STABLE_ID" 2.0.0)"
  [ "$ST_TOT" = "0" ] && [ "$ST_FAIL" = "0" ] \
    || fail "stable-ring agent evaluated the canary build (stats=$ST_TOT/$ST_FAIL)"
  pass "stable-ring agent never received the canary build"
fi

# Canary halt: the observed error rate crosses the plan's halt threshold
# (default 20 per-mille); the operator response is a signed revocation.
read -r TOT FAIL <<< "$(stats_for "$(echo "$CANARY_ID" | cut -d' ' -f1)" 2.0.0)"
RATE=$(( FAIL * 1000 / TOT ))
[ "$RATE" -ge 20 ] \
  && pass "canary error rate ${RATE} per-mille >= halt threshold 20 — halting" \
  || fail "canary error rate ${RATE} per-mille below halt threshold"
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --kind module --name labmod --version 2.0.0 --ring canary --revoke \
  --out-dir /targets >/dev/null
read -r _ F0 <<< "$(stats_for "$(echo "$CANARY_ID" | cut -d' ' -f1)" 2.0.0)"
sleep 10
read -r _ F1 <<< "$(stats_for "$(echo "$CANARY_ID" | cut -d' ' -f1)" 2.0.0)"
[ "$((F1 - F0))" -le 1 ] \
  && pass "revoked canary build no longer evaluated (failures frozen at $F1)" \
  || fail "agent still evaluating revoked build (failures $F0 -> $F1)"
for d in $CANARY_STATES $STABLE_STATES; do
  [ "$(mod_current "$d")" = "1.0.0" ] || fail "module drifted at $d after halt"
done

# Good canary build v3.0.0: canary agents adopt it (previous=1.0.0 recorded
# for rollback); stable agents still cannot see it.
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --artifact "$TMP/good.wat" --kind module --name labmod --version 3.0.0 \
  --ring canary --out-dir /targets >/dev/null
for d in $CANARY_STATES; do
  ok=0
  for i in $(seq 1 90); do
    [ "$(mod_current "$d")" = "3.0.0" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "canary agent at $d did not adopt labmod 3.0.0"
done
pass "canary agent(s) adopted good build labmod 3.0.0"
for d in $STABLE_STATES; do
  [ "$(mod_current "$d")" = "1.0.0" ] \
    || fail "stable-ring agent adopted canary build at $d"
done
[ -n "$STABLE_STATES" ] && pass "stable-ring agent still on 1.0.0"

# Fleet kill switch: revoke the running canary version -> agents roll back
# to the recorded previous known-good release.
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --kind module --name labmod --version 3.0.0 --ring canary --revoke \
  --out-dir /targets >/dev/null
for d in $CANARY_STATES; do
  ok=0
  for i in $(seq 1 90); do
    [ "$(mod_current "$d")" = "1.0.0" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "agent at $d did not roll back from revoked 3.0.0"
done
pass "revoked running version triggered rollback to labmod 1.0.0"

echo "[e2e] agent binary self-update: canary adopt -> bad build rollback -> revoke rollback"
# §11 Phase 7 binary self-update. `agent run` is a supervisor that swaps
# {state_dir}/self-update/bin/active only after the candidate survives a
# supervised health window; bin/prev is the rollback target. The same signed
# targets.json + ring plan drives it — agent-kind releases are evaluated
# alongside module releases. State is observable on the ro agent volumes.
su_current() { jq -r '.current_version // empty' "$1/self-update/state.json" 2>/dev/null; }
su_suppressed() { jq -r '(.suppressed // []) | join(",")' "$1/self-update/state.json" 2>/dev/null; }

cp /usr/local/bin/agent "$TMP/agent-bin"
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --artifact "$TMP/agent-bin" --kind agent --name safe-endpoint-agent \
  --version 1.0.0 --ring canary --out-dir /targets >/dev/null

for d in $CANARY_STATES; do
  ok=0
  for i in $(seq 1 120); do
    [ "$(su_current "$d")" = "1.0.0" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "canary agent at $d did not adopt agent binary 1.0.0 (current=$(su_current "$d"))"
done
pass "canary agent(s) adopted agent binary 1.0.0 via supervised swap + health window"
for d in $STABLE_STATES; do
  [ "$(su_current "$d")" != "1.0.0" ] \
    || fail "stable-ring agent self-updated to the canary binary at $d"
done
[ -n "$STABLE_STATES" ] && pass "stable-ring agent did not receive the canary binary"

# The adopted build must still do real work: dispatch a job and wait for its
# result (the lab publishes the same agent bytes under a new version label —
# this proves the swap/restart/health machinery end-to-end, not new code).
PROPOSE3=$(curl -fsS \
  -H "x-safe-tenant: tenant-a" \
  -H 'x-safe-principal: {"kind":"ai_agent","id":"ai-lab"}' \
  -H "content-type: application/json" \
  -d "{\"tenant_id\":\"tenant-a\",\"agent_id\":\"${ENROLL_AGENT_ID}\",\"env\":\"prod\",\"params\":{},\"requested_by\":{\"kind\":\"ai_agent\",\"id\":\"ai-lab\"}}" \
  "$API_URL/mcp/tools/inventory")
JOB3_ID=$(printf '%s' "$PROPOSE3" | jq -r '.job_id')
[ -n "$JOB3_ID" ] && [ "$JOB3_ID" != "null" ] || fail "post-self-update proposal returned no job id"
for i in $(seq 1 45); do
  RESULTS=$(ingest_cp \
    "https://${INGEST_HOST}:${MTLS_PORT}/results")
  printf '%s' "$RESULTS" | jq -e --arg id "$JOB3_ID" 'any(.[]; .job_id == $id)' >/dev/null 2>&1 && break
  sleep 1
done
printf '%s' "$RESULTS" | jq -e --arg id "$JOB3_ID" 'any(.[]; .job_id == $id)' >/dev/null \
  || fail "self-updated agent produced no result for $JOB3_ID"
pass "self-updated agent still executes jobs ($JOB3_ID)"

# Bad canary binary: /bin/false is a valid ELF that exits immediately — the
# supervised health window must fail it MAX_ATTEMPTS times, restore bin/prev,
# and suppress the version so it is never retried.
cp /bin/false "$TMP/bad-agent" 2>/dev/null || cp /usr/bin/false "$TMP/bad-agent"
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --artifact "$TMP/bad-agent" --kind agent --name safe-endpoint-agent \
  --version 1.1.0 --ring canary --out-dir /targets >/dev/null
for d in $CANARY_STATES; do
  ok=0
  for i in $(seq 1 150); do
    [ "$(su_current "$d")" = "1.0.0" ] && [[ "$(su_suppressed "$d")" == *"1.1.0"* ]] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "bad agent binary not rolled back at $d (current=$(su_current "$d") suppressed=$(su_suppressed "$d"))"
done
pass "bad agent binary failed the health window, rolled back, and was suppressed"

# Fleet kill switch on the binary channel: adopt a fresh good build, then
# revoke the *running* version -> the worker requests rollback, the
# supervisor restores bin/prev (the non-revoked previous) and respawns.
# (Revoking 1.0.0 instead would be refused: after the failed 1.1.0, bin/prev
# holds the 1.0.0 bytes, so the only rollback target is itself revoked —
# fail-closed is covered by rollback_target's revoked check.)
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --artifact "$TMP/agent-bin" --kind agent --name safe-endpoint-agent \
  --version 1.2.0 --ring canary --out-dir /targets >/dev/null
for d in $CANARY_STATES; do
  ok=0
  for i in $(seq 1 120); do
    [ "$(su_current "$d")" = "1.2.0" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "canary agent at $d did not adopt agent binary 1.2.0 (current=$(su_current "$d"))"
done
pass "canary agent(s) adopted agent binary 1.2.0"
keyctl publish-target --key "$MS_KEY" --existing /targets/targets.json \
  --kind agent --name safe-endpoint-agent --version 1.2.0 --ring canary --revoke \
  --out-dir /targets >/dev/null
for d in $CANARY_STATES; do
  ok=0
  for i in $(seq 1 120); do
    [ "$(su_current "$d")" = "1.0.0" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = 1 ] || fail "revoked agent binary did not roll back at $d (current=$(su_current "$d"))"
done
pass "revoked running agent binary triggered rollback to previous build"

echo "[e2e] admin paths: token creation -> enroll -> revocation kill-switch"
# Unauthenticated and under-privileged callers are refused.
set +e
NOAUTH_CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  "$API_URL/api/admin/enrollment-tokens?tenant_id=tenant-a" \
  -H 'content-type: application/json' \
  -d '{"tenant_id":"tenant-a","env":"prod"}')
AI_PRINCIPAL=$(jq -rn '{kind:"ai_agent",id:"ai-lab"}' | jq -sRr @uri)
AI_CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  "$API_URL/api/admin/enrollment-tokens?tenant_id=tenant-a&principal=${AI_PRINCIPAL}" \
  -H 'content-type: application/json' \
  -d '{"tenant_id":"tenant-a","env":"prod"}')
# A token minted for a different tenant than the caller's scope is refused.
TENANT_CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  "$API_URL/api/admin/enrollment-tokens?tenant_id=tenant-b&principal=${APPROVER_PRINCIPAL}" \
  -H 'content-type: application/json' \
  -d '{"tenant_id":"tenant-a","env":"prod"}')
set -e
[ "$NOAUTH_CODE" = "401" ] && pass "enrollment-token creation refuses unauthenticated caller" \
  || fail "unauthenticated token creation got HTTP $NOAUTH_CODE"
[ "$AI_CODE" = "403" ] && pass "ai principal cannot create enrollment tokens (HTTP $AI_CODE)" \
  || fail "ai principal created a token (HTTP $AI_CODE)"
[ "$TENANT_CODE" = "403" ] && pass "token tenant must match caller scope (HTTP $TENANT_CODE)" \
  || fail "cross-tenant token creation got HTTP $TENANT_CODE"

# The authorized human admin mints a token; it enrolls a fresh agent end-to-end.
TOKEN_RESP=$(curl -fsS -X POST \
  "$API_URL/api/admin/enrollment-tokens?tenant_id=tenant-a&principal=${APPROVER_PRINCIPAL}" \
  -H 'content-type: application/json' \
  -d '{"tenant_id":"tenant-a","env":"prod","max_uses":1,"ttl_secs":3600}')
NEW_TOKEN=$(printf '%s' "$TOKEN_RESP" | jq -r '.token')
[ -n "$NEW_TOKEN" ] && [ "$NEW_TOKEN" != "null" ] \
  && pass "admin created enrollment token via API" \
  || fail "token creation returned no token: $TOKEN_RESP"

# §8.3: agent_id is derived from the identity keys — mint a throwaway
# identity and send its derived id + pubkeys.
agent id --key "$TMP/adm-id.json" > "$TMP/adm-id.txt"
ADMIN_AID=$(sed -n 's/^agent_id: //p' "$TMP/adm-id.txt")
ADM_ED=$(sed -n 's/^identity_ed25519: //p' "$TMP/adm-id.txt")
ADM_ML=$(sed -n 's/^identity_ml_dsa: //p' "$TMP/adm-id.txt")
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$TMP/adm.key" -subj "/CN=admin-agent" -out "$TMP/adm.csr" >/dev/null 2>&1
CSR_PEM=$(cat "$TMP/adm.csr")
ENROLL_OUT=$(jq -n --arg tok "$NEW_TOKEN" --arg aid "$ADMIN_AID" --arg csr "$CSR_PEM" \
    --arg ed "$ADM_ED" --arg ml "$ADM_ML" \
  '{token:$tok, agent_id:$aid, tenant_id:"tenant-a", csr_pem:$csr, hostname:"h", os:"linux", machine_id_hash:"m", identity_ed25519:$ed, identity_ml_dsa:$ml}' \
  | curl -fsS --cacert "$LAB/pki/ca.pem" \
      -X POST "https://${INGEST_HOST}:${ENROLL_PORT}/enroll" -H "content-type: application/json" --data-binary @-)
# cert_chain_pem is leaf+CA; the client cert file needs the leaf only.
printf '%s' "$ENROLL_OUT" | jq -r '.cert_chain_pem' \
  | awk '/-----BEGIN CERTIFICATE-----/{n++} n==1{print} n==2{exit}' > "$TMP/adm-leaf.pem"
[ -s "$TMP/adm-leaf.pem" ] || fail "enroll response had no leaf cert: $ENROLL_OUT"

HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" \
  | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest \
      -CAfile "$LAB/pki/ca.pem" -cert "$TMP/adm-leaf.pem" -key "$TMP/adm.key" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' \
  && pass "API-minted token enrolled agent $ADMIN_AID over mTLS" \
  || fail "token-enrolled agent cert rejected: $HTTP"

# Admin listing shows the new agent; revocation then cuts it off entirely.
AGENTS_JSON=$(curl -fsS \
  "$API_URL/api/admin/agents?tenant_id=tenant-a&principal=${APPROVER_PRINCIPAL}")
printf '%s' "$AGENTS_JSON" | jq -e --arg id "$ADMIN_AID" \
  'any(.[]; .agent_id == $id and .revoked == false)' >/dev/null \
  && pass "admin agent listing includes $ADMIN_AID" \
  || fail "agent listing missing $ADMIN_AID: $AGENTS_JSON"

curl -fsS -X POST \
  "$API_URL/api/admin/agents/revoke?tenant_id=tenant-a&principal=${APPROVER_PRINCIPAL}" \
  -H 'content-type: application/json' \
  -d "{\"agent_id\":\"$ADMIN_AID\"}" >/dev/null \
  && pass "admin revoked agent $ADMIN_AID" \
  || fail "agent revocation call failed"

HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" \
  | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest \
      -CAfile "$LAB/pki/ca.pem" -cert "$TMP/adm-leaf.pem" -key "$TMP/adm.key" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' \
  && fail "revoked agent still authenticated over mTLS" \
  || pass "revoked agent gets nothing (mTLS auth refused)"

# A well-formed renew (real CSR) must still be refused — revocation is
# checked before any cert is issued.
RENEW_CODE=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$LAB/pki/ca.pem" \
  --cert "$TMP/adm-leaf.pem" --key "$TMP/adm.key" \
  -X POST "https://${INGEST_HOST}:${MTLS_PORT}/agent/renew" \
  -H 'content-type: application/json' \
  -d "$(jq -n --arg csr "$(cat "$TMP/adm.csr")" '{csr_pem:$csr}')")
[ "$RENEW_CODE" = "401" ] && pass "revoked agent cannot renew (HTTP $RENEW_CODE)" \
  || fail "revoked agent renew got HTTP $RENEW_CODE"

DISP_CODE=$(curl -sS --noproxy '*' --connect-timeout 5 \
  --cacert "$LAB/pki/ca.pem" \
  --cert "$LAB/control-plane/client.pem" --key "$LAB/control-plane/client.key" \
  -o /dev/null -w '%{http_code}' -X POST \
  -H 'content-type: application/json' \
  -d "{\"agent_id\":\"$ADMIN_AID\",\"envelope\":{\"envelope_version\":1,\"payload\":\"e30=\",\"signatures\":[],\"approvals\":[]}}" \
  "https://${INGEST_HOST}:${MTLS_PORT}/dispatch")
[ "$DISP_CODE" = "400" ] && pass "revoked agent cannot be dispatched to (HTTP $DISP_CODE)" \
  || fail "dispatch to revoked agent got HTTP $DISP_CODE"

echo "[e2e] live trust refresh: signed policy update + rollback protection (§6.3)"
# The mirror serves signed trust docs at /trust/ (truststate volume, mounted
# rw for this runner). Both daemon agents poll --trust-secs=5 and adopt only
# verified, strictly-newer docs; adopted docs persist under {state}/trust/.
POLICY_KEY="$LAB/trust/keys/policy.json"
jq -r '.payload' "$LAB/trust/policy.signed.json" | base64 -d > "$TMP/policy-payload.json"
jq '.version = 2' "$TMP/policy-payload.json" > "$TMP/policy-v2.json"
keyctl sign-metadata --key "$POLICY_KEY" --role policy \
  --in "$TMP/policy-v2.json" --out "$TMP/policy-v2.signed.json"
# The other two docs must exist at the endpoint; publish unchanged copies.
cp "$LAB/trust/root.json" /trust/root.json
cp "$LAB/trust/approvers.signed.json" /trust/approvers.signed.json
cp "$TMP/policy-v2.signed.json" /trust/policy.signed.json
# keyctl writes 0600; the mirror's nginx worker needs read access.
chmod 644 /trust/*.json

policy_version() { # $1 = state volume mount (/enrollstate or /agentstate)
  jq -r '.payload' "$1/trust/policy.signed.json" 2>/dev/null | base64 -d 2>/dev/null \
    | jq -r '.version' 2>/dev/null || echo 0
}
V2_SEEN=0
for i in $(seq 1 40); do
  if [ "$(policy_version /enrollstate)" = "2" ] && [ "$(policy_version /agentstate)" = "2" ]; then
    V2_SEEN=1; break
  fi
  sleep 1
done
[ "$V2_SEEN" = 1 ] \
  && pass "agents adopted signed policy v2 via live refresh" \
  || fail "policy v2 not adopted (enroll=$(policy_version /enrollstate) staging=$(policy_version /agentstate))"

# Rollback protection: republish the ORIGINAL v1 doc — a replay must not
# downgrade the applied v2 on either agent.
cp "$LAB/trust/policy.signed.json" /trust/policy.signed.json
chmod 644 /trust/policy.signed.json
sleep 12
[ "$(policy_version /enrollstate)" = "2" ] && [ "$(policy_version /agentstate)" = "2" ] \
  && pass "replayed policy v1 rejected — no downgrade" \
  || fail "policy downgrade accepted (enroll=$(policy_version /enrollstate) staging=$(policy_version /agentstate))"

# Forgery: a v3 doc signed by the WRONG role key must fail verification.
jq '.version = 3' "$TMP/policy-payload.json" > "$TMP/policy-v3.json"
keyctl sign-metadata --key "$LAB/trust/keys/module-signer.json" --role policy \
  --in "$TMP/policy-v3.json" --out "$TMP/policy-v3-evil.signed.json"
cp "$TMP/policy-v3-evil.signed.json" /trust/policy.signed.json
chmod 644 /trust/policy.signed.json
sleep 12
[ "$(policy_version /enrollstate)" = "2" ] && [ "$(policy_version /agentstate)" = "2" ] \
  && pass "wrong-key policy v3 rejected — signature verification holds" \
  || fail "forged policy adopted (enroll=$(policy_version /enrollstate) staging=$(policy_version /agentstate))"
# Restore the good v2 doc so later sections see a consistent mirror state.
cp "$TMP/policy-v2.signed.json" /trust/policy.signed.json
chmod 644 /trust/policy.signed.json

echo "[e2e] audit checkpoints: ckptsvc signs + publishes (§13)"
# ckptsvc holds the audit-checkpoint key; ingest posts per-tenant commitments
# every --checkpoint-secs (20s in lab). Probes mirror the casvc section.
CKPT_HOST="${CKPT_HOST:-ckpt}"
CKPT_PORT="${CKPT_PORT:-9446}"
set +e
curl --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' -sS -o /dev/null \
  "https://${CKPT_HOST}:${CKPT_PORT}/healthz" >/dev/null 2>&1
CKPT_NO_CERT_RC=$?
CKPT_AGENT=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/agent/client.pem" --key "$LAB/agent/client.key" \
  -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' \
  -d '{"tenant_id":"tenant-a","version":1,"created_at":1,"last_seq_per_agent":{},"merkle_root":""}' \
  "https://${CKPT_HOST}:${CKPT_PORT}/checkpoint" 2>/dev/null)
CKPT_CP=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/control-plane/client.pem" --key "$LAB/control-plane/client.key" \
  -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' \
  -d '{"tenant_id":"tenant-a","version":1,"created_at":1,"last_seq_per_agent":{},"merkle_root":""}' \
  "https://${CKPT_HOST}:${CKPT_PORT}/checkpoint" 2>/dev/null)
CKPT_INGEST=$(curl -sS --cacert "$LAB/pki/ca.pem" --connect-timeout 5 --noproxy '*' \
  --cert "$LAB/pki/ingest-ca-client.pem" --key "$LAB/pki/ingest-ca-client.key" \
  -o /dev/null -w '%{http_code}' "https://${CKPT_HOST}:${CKPT_PORT}/healthz" 2>/dev/null)
set -e
[ $CKPT_NO_CERT_RC -ne 0 ] && pass "ckptsvc rejects missing client cert" \
  || fail "ckptsvc accepted a certless client"
[ "$CKPT_AGENT" = "404" ] && pass "agent cert cannot call ckptsvc /checkpoint" \
  || fail "agent cert reached ckptsvc (HTTP $CKPT_AGENT)"
[ "$CKPT_CP" = "404" ] && pass "control-plane cert cannot call ckptsvc /checkpoint" \
  || fail "control-plane cert reached ckptsvc (HTTP $CKPT_CP)"
[ "$CKPT_INGEST" = "200" ] && pass "ingest-ca-client identity reaches ckptsvc" \
  || fail "ingest-ca-client rejected by ckptsvc (HTTP $CKPT_INGEST)"

# Wait for published checkpoints on the mirror, then verify the newest one
# against the signed root — this is the auditor path (§13).
LATEST_CP=""
for i in $(seq 1 90); do
  # Find the highest published version by probing upward until a 404.
  V=""
  for n in $(seq 1 60); do
    CODE=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 \
      "http://mirror/checkpoints/tenant-a/${n}.json")
    if [ "$CODE" = "200" ]; then V=$n; else break; fi
  done
  if [ -n "$V" ] && [ "$V" -ge 2 ]; then
    curl -fsS "http://mirror/checkpoints/tenant-a/${V}.json" -o "$TMP/cp.json"
    LATEST_CP="$V"
    break
  fi
  sleep 2
done
[ -n "$LATEST_CP" ] \
  && pass "ckptsvc published audit checkpoint v$LATEST_CP to mirror" \
  || fail "no audit checkpoint published to mirror"

VERIFY_OUT=$(keyctl checkpoint-verify --trust "$LAB/trust/root.json" \
  --checkpoint "$TMP/cp.json" 2>&1) && RC=0 || RC=$?
[ $RC -eq 0 ] && pass "checkpoint signature verifies under audit-checkpoint role" \
  || fail "checkpoint verification failed: $VERIFY_OUT"
echo "$VERIFY_OUT" | grep -q "tenant=tenant-a" \
  && pass "checkpoint commits to tenant-a" \
  || fail "checkpoint tenant mismatch: $VERIFY_OUT"
# The checkpoint must actually cover agent audit heads by now.
AGENTS_IN_CP=$(jq -r '.payload' "$TMP/cp.json" | base64 -d | jq '.last_seq_per_agent | length')
[ "$AGENTS_IN_CP" -gt 0 ] \
  && pass "checkpoint covers $AGENTS_IN_CP agent audit head(s)" \
  || fail "checkpoint has no agent coverage: $(jq -r '.payload' "$TMP/cp.json" | base64 -d)"

# Tamper-evidence: editing the payload must break verification.
jq -r '.payload' "$TMP/cp.json" | base64 -d > "$TMP/cp-payload.json"
jq '.version = 999' "$TMP/cp-payload.json" > "$TMP/cp-payload-tampered.json"
jq --rawfile p "$TMP/cp-payload-tampered.json" \
  '{payload: ($p | @base64), signatures: .signatures}' "$TMP/cp.json" > "$TMP/cp-tampered.json"
if keyctl checkpoint-verify --trust "$LAB/trust/root.json" \
    --checkpoint "$TMP/cp-tampered.json" >/dev/null 2>&1; then
  fail "tampered checkpoint verified — signature check broken"
else
  pass "tampered checkpoint rejected by verification"
fi

echo "[e2e] durable ingest state: restart survival (§8 enrollment, §13 audit)"
# Snapshot control-plane-visible state, trigger the lab-only restart shim
# (control-plane mTLS, same as /dispatch), and verify nothing was lost when the
# service comes back on its persisted state dir.
RESULTS_BEFORE=$(ingest_cp \
  "https://${INGEST_HOST}:${MTLS_PORT}/results" | jq 'length')
AUDIT_BEFORE=$(ingest_cp \
  -H "x-agent-id: $ENROLL_AGENT_ID" \
  "https://${INGEST_HOST}:${MTLS_PORT}/audit" | jq 'length')
[ "$RESULTS_BEFORE" -gt 0 ] && [ "$AUDIT_BEFORE" -gt 0 ] \
  || fail "pre-restart state empty (results=$RESULTS_BEFORE audit=$AUDIT_BEFORE)"

ingest_cp \
  -X POST "https://${INGEST_HOST}:${MTLS_PORT}/admin/restart" >/dev/null

UP=0
for i in $(seq 1 60); do
  if curl --cacert "$LAB/pki/ca.pem" --connect-timeout 2 --noproxy '*' -sS -o /dev/null "https://${INGEST_HOST}:${ENROLL_PORT}/" 2>/dev/null; then
    UP=1; break
  fi
  sleep 1
done
[ "$UP" = 1 ] || fail "ingest did not come back after restart"

# Enrollment survived: the existing client cert still authenticates over mTLS.
HTTP=$(printf "GET /agent/jobs HTTP/1.1\r\nHost: ingest\r\nConnection: close\r\n\r\n" | openssl s_client -connect "${INGEST_HOST}:${MTLS_PORT}" -servername ingest -CAfile "$LAB/pki/ca.pem" -cert "$LAB/agent/client.pem" -key "$LAB/agent/client.key" -quiet 2>/dev/null || true)
echo "$HTTP" | grep -q '"jobs"' && pass "agent mTLS auth works after ingest restart" \
  || fail "agent cert rejected after ingest restart (enrollment state lost?)"

RESULTS_AFTER=$(ingest_cp \
  "https://${INGEST_HOST}:${MTLS_PORT}/results" | jq 'length')
AUDIT_AFTER=$(ingest_cp \
  -H "x-agent-id: $ENROLL_AGENT_ID" \
  "https://${INGEST_HOST}:${MTLS_PORT}/audit" | jq 'length')
[ "$RESULTS_AFTER" -ge "$RESULTS_BEFORE" ] \
  || fail "results lost across restart ($RESULTS_BEFORE -> $RESULTS_AFTER)"
[ "$AUDIT_AFTER" -ge "$AUDIT_BEFORE" ] \
  || fail "audit entries lost across restart ($AUDIT_BEFORE -> $AUDIT_AFTER)"
pass "ingest state survived restart (results=$RESULTS_AFTER audit=$AUDIT_AFTER)"

# Audit chain continuity: dispatch a fresh job; the agent's next upload must
# continue from the restored head — a reset head would reject it as a gap.
PROPOSE2=$(curl -fsS \
  -H "x-safe-tenant: tenant-a" \
  -H 'x-safe-principal: {"kind":"ai_agent","id":"ai-lab"}' \
  -H "content-type: application/json" \
  -d "{\"tenant_id\":\"tenant-a\",\"agent_id\":\"${ENROLL_AGENT_ID}\",\"env\":\"prod\",\"params\":{},\"requested_by\":{\"kind\":\"ai_agent\",\"id\":\"ai-lab\"}}" \
  "$API_URL/mcp/tools/inventory")
JOB2_ID=$(printf '%s' "$PROPOSE2" | jq -r '.job_id')
[ -n "$JOB2_ID" ] && [ "$JOB2_ID" != "null" ] || fail "post-restart proposal returned no job id"

for i in $(seq 1 45); do
  RESULTS=$(ingest_cp \
    "https://${INGEST_HOST}:${MTLS_PORT}/results")
  if printf '%s' "$RESULTS" | jq -e --arg id "$JOB2_ID" 'any(.[]; .job_id == $id)' >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
printf '%s' "$RESULTS" | jq -e --arg id "$JOB2_ID" 'any(.[]; .job_id == $id)' >/dev/null \
  || fail "post-restart job $JOB2_ID produced no result"
pass "post-restart job $JOB2_ID executed and result recorded"

for i in $(seq 1 45); do
  AUDIT_NOW=$(ingest_cp \
    -H "x-agent-id: $ENROLL_AGENT_ID" \
    "https://${INGEST_HOST}:${MTLS_PORT}/audit" | jq 'length')
  [ "$AUDIT_NOW" -gt "$AUDIT_AFTER" ] && break
  sleep 1
done
[ "$AUDIT_NOW" -gt "$AUDIT_AFTER" ] \
  || fail "audit chain did not continue after restart (head reset?)"
pass "audit chain continued across restart ($AUDIT_AFTER -> $AUDIT_NOW entries)"

echo ""
echo "=== ALL LAB E2E CHECKS PASSED ==="
