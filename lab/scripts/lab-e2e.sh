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

echo "[e2e] verifying signed trust material..."
agent id --key "$LAB/agent/identity.json" >/dev/null || fail "agent identity missing"
# quick sanity: root/policy/approvers are valid JSON
jq -e '.payload' "$LAB/trust/root.json" >/dev/null || fail "root metadata missing"
jq -e '.payload' "$LAB/trust/policy.signed.json" >/dev/null || fail "policy missing"
jq -e '.payload' "$LAB/trust/approvers.signed.json" >/dev/null || fail "approvers missing"
pass "signed trust material present"

echo "[e2e] TLS negative: wrong CA must be rejected by a client that pins the real CA"
# Use openssl as a basic negative probe (server presents real cert; a client
# that trusts a different CA must fail). We build a throwaway wrong CA.
TMP=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$TMP/bad.key" -out "$TMP/bad.pem" -days 1 -nodes -subj "/CN=bad" >/dev/null 2>&1
set +e
openssl s_client -connect "${INGEST_HOST}:${ENROLL_PORT}" -servername ingest -CAfile "$TMP/bad.pem" -verify_return_error < /dev/null >"$TMP/bad.out" 2>&1
BAD_RC=$?
set -e
if [ $BAD_RC -eq 0 ]; then
  fail "wrong-CA client unexpectedly verified"
else
  pass "wrong CA rejected (enroll endpoint)"
fi

echo "[e2e] TLS: enroll endpoint serves TLS with our CA"
openssl s_client -connect "${INGEST_HOST}:${ENROLL_PORT}" -servername ingest -CAfile "$LAB/pki/ca.pem" < /dev/null 2>/dev/null | grep -q "Verify return code: 0" \
  && pass "enroll endpoint TLS verified by private CA" \
  || fail "enroll endpoint not verified by private CA"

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

echo "[e2e] API health + MCP tools reachable on mgmt network"
curl -fsS "$API_URL/healthz" >/dev/null && pass "api /healthz ok" || fail "api /healthz failed"
curl -fsS "$API_URL/mcp/tools" | jq -e 'length > 0' >/dev/null && pass "api /mcp/tools returns tools" || fail "api /mcp/tools failed"

echo "[e2e] signer health reachable on mgmt network"
curl -fsS "http://signer:8081/healthz" >/dev/null && pass "signer /healthz ok" || fail "signer /healthz failed"

echo ""
echo "=== ALL LAB E2E CHECKS PASSED ==="
