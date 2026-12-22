#!/usr/bin/env bash
set -euo pipefail

# Lab bootstrap (runs inside the lab container).
# Generates: trust metadata (keyctl), a private CA, ingest server cert, and a
# pre-enrolled agent client cert + identity. Also writes a one-time enrollment
# token record for the enroll-flow test.
#
# Outputs under /lab (mounted volume):
#   trust/root.json policy.signed.json approvers.signed.json keys/...
#   pki/ca.pem pki/ca.key pki/server.pem pki/server.key pki/server-pin.hex
#   agent/identity.json agent/client.pem agent/client.key agent/agent-id
#   ingest/bootstrap-token.json

OUT="${1:-/lab}"
mkdir -p "$OUT/pki" "$OUT/agent" "$OUT/ingest"

# Control-plane client identity for ingest's mTLS listener (§7.3): the API
# (job dispatch + inventory proxy) and the e2e runner (results/audit reads,
# module stats, restart drill) authenticate with this cert. Ingest authorizes
# the SPIFFE SAN via --control-plane-san; it is never an agent identity, so
# agent routes reject it and vice versa. Idempotent: signed by the stable
# lab CA, so it can be (re)issued on already-initialized volumes.
issue_control_plane() {
  mkdir -p "$OUT/control-plane"
  # -CAserial needs an existing serial file; the first -CAcreateserial in
  # pki/ normally created it, but don't depend on cwd or prior state.
  [ -f "$OUT/pki/ca.srl" ] || openssl rand -hex 16 | tr -d '\n' > "$OUT/pki/ca.srl"
  cat > "$OUT/control-plane/client.ext" <<EOF
subjectAltName=URI:spiffe://safe-endpoint.local/service/control-plane
extendedKeyUsage=clientAuth
keyUsage=digitalSignature
EOF
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$OUT/control-plane/client.key" -out "$OUT/control-plane/client.csr" \
    -nodes -subj "/CN=control-plane" >/dev/null 2>&1
  openssl x509 -req -in "$OUT/control-plane/client.csr" \
    -CA "$OUT/pki/ca.pem" -CAkey "$OUT/pki/ca.key" -CAserial "$OUT/pki/ca.srl" \
    -out "$OUT/control-plane/client.pem" -days 30 -sha256 \
    -extfile "$OUT/control-plane/client.ext" >/dev/null 2>&1
  chmod 600 "$OUT/control-plane/client.key"
}

# casvc (§7.1): the only service holding the CA key. It serves mTLS on the
# mgmt network only; ingest reaches it with the dedicated ingest-ca-client
# identity below. Agent certs can never call it.
issue_ca_certs() {
  [ -f "$OUT/pki/ca.srl" ] || openssl rand -hex 16 | tr -d '\n' > "$OUT/pki/ca.srl"
  # casvc server cert (SAN DNS:ca for in-network clients).
  cat > "$OUT/pki/ca-server.ext" <<EOF
subjectAltName=DNS:ca,DNS:localhost
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$OUT/pki/ca-server.key" -out "$OUT/pki/ca-server.csr" \
    -nodes -subj "/CN=ca" >/dev/null 2>&1
  openssl x509 -req -in "$OUT/pki/ca-server.csr" \
    -CA "$OUT/pki/ca.pem" -CAkey "$OUT/pki/ca.key" -CAserial "$OUT/pki/ca.srl" \
    -out "$OUT/pki/ca-server.pem" -days 30 -sha256 \
    -extfile "$OUT/pki/ca-server.ext" >/dev/null 2>&1
  # ingest -> casvc client identity (the only SAN casvc authorizes for /issue).
  mkdir -p "$OUT/pki"
  cat > "$OUT/pki/ingest-ca-client.ext" <<EOF
subjectAltName=URI:spiffe://safe-endpoint.local/service/ingest
extendedKeyUsage=clientAuth
keyUsage=digitalSignature
EOF
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$OUT/pki/ingest-ca-client.key" -out "$OUT/pki/ingest-ca-client.csr" \
    -nodes -subj "/CN=ingest-ca-client" >/dev/null 2>&1
  openssl x509 -req -in "$OUT/pki/ingest-ca-client.csr" \
    -CA "$OUT/pki/ca.pem" -CAkey "$OUT/pki/ca.key" -CAserial "$OUT/pki/ca.srl" \
    -out "$OUT/pki/ingest-ca-client.pem" -days 30 -sha256 \
    -extfile "$OUT/pki/ingest-ca-client.ext" >/dev/null 2>&1
  chmod 600 "$OUT/pki/ingest-ca-client.key"
  # ckptsvc (§13): audit-checkpoint signer, mgmt network only. It reuses the
  # ingest-ca-client identity (SAN service/ingest) as its only authorized
  # caller — same service identity that already talks to casvc.
  cat > "$OUT/pki/ckpt-server.ext" <<EOF
subjectAltName=DNS:ckpt,DNS:localhost
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$OUT/pki/ckpt-server.key" -out "$OUT/pki/ckpt-server.csr" \
    -nodes -subj "/CN=ckpt" >/dev/null 2>&1
  openssl x509 -req -in "$OUT/pki/ckpt-server.csr" \
    -CA "$OUT/pki/ca.pem" -CAkey "$OUT/pki/ca.key" -CAserial "$OUT/pki/ca.srl" \
    -out "$OUT/pki/ckpt-server.pem" -days 30 -sha256 \
    -extfile "$OUT/pki/ckpt-server.ext" >/dev/null 2>&1
}

# Init is once-per-volume: regenerating the CA/trust material on every `up`
# would invalidate certs held by long-running services. Wipe the volume
# (`compose down -v`) for a fresh lab. Identities added after first init are
# backfilled against the stable CA.
if [ -f "$OUT/.initialized" ]; then
  if [ -f "$OUT/pki/ca.pem" ]; then
    [ -f "$OUT/control-plane/client.pem" ] || issue_control_plane
    { [ -f "$OUT/pki/ca-server.pem" ] && [ -f "$OUT/pki/ingest-ca-client.pem" ] \
      && [ -f "$OUT/pki/ckpt-server.pem" ]; } \
      || issue_ca_certs
    echo "[lab-init] backfilled post-init certs if missing"
  fi
  echo "[lab-init] already initialized, skipping"
  exit 0
fi

echo "[lab-init] generating trust metadata..."
keyctl lab-init --out "$OUT/trust"

echo "[lab-init] generating private CA + server cert..."
cd "$OUT/pki"
# CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout ca.key -out ca.pem -days 30 -nodes -subj "/CN=safe-endpoint-lab-ca" >/dev/null 2>&1

# Ingest server cert (SAN DNS:ingest + localhost for host-side tests)
cat > server.ext <<'EOF'
subjectAltName=DNS:ingest,DNS:localhost
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout server.key -out server.csr -nodes -subj "/CN=ingest" >/dev/null 2>&1
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out server.pem -days 30 -sha256 -extfile server.ext >/dev/null 2>&1

# SPKI pin (SHA-256 of DER SPKI) for the server cert
openssl x509 -in server.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | od -An -tx1 | tr -d ' \n' > server-pin.hex

# Signer mTLS pair (§4 separation): the signer serves TLS 1.3 with required
# client auth; the API is the only client. Both certs chain to the lab CA.
cat > "$OUT/pki/signer-server.ext" <<EOF
subjectAltName=DNS:signer,DNS:localhost
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$OUT/pki/signer-server.key" -out "$OUT/pki/signer-server.csr" \
  -nodes -subj "/CN=signer" >/dev/null 2>&1
openssl x509 -req -in "$OUT/pki/signer-server.csr" -CA ca.pem -CAkey ca.key \
  -CAcreateserial -out "$OUT/pki/signer-server.pem" -days 30 -sha256 \
  -extfile "$OUT/pki/signer-server.ext" >/dev/null 2>&1

cat > "$OUT/pki/api-client.ext" <<EOF
extendedKeyUsage=clientAuth
keyUsage=digitalSignature
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$OUT/pki/api-client.key" -out "$OUT/pki/api-client.csr" \
  -nodes -subj "/CN=api" >/dev/null 2>&1
openssl x509 -req -in "$OUT/pki/api-client.csr" -CA ca.pem -CAkey ca.key \
  -CAcreateserial -out "$OUT/pki/api-client.pem" -days 30 -sha256 \
  -extfile "$OUT/pki/api-client.ext" >/dev/null 2>&1

echo "[lab-init] generating agent identity + client cert..."
# Agent identity key (hybrid) - agent derives its own ID from this key.
keyctl keygen --out "$OUT/agent/identity.json" >/dev/null
AGENT_ID=$(agent id --key "$OUT/agent/identity.json" | sed -n 's/^agent_id: //p')
echo -n "$AGENT_ID" > "$OUT/agent/agent-id"
echo "[lab-init] agent_id=$AGENT_ID"

# Issue client cert with SPIFFE SAN binding tenant+agent_id (spec §7.1/§8).
# We generate a fresh ECDSA key for mTLS client auth; identity binding is the
# agent_id in the SAN (issued only after token verification in real enroll).
# For the pre-provisioned lab agent we sign directly with the lab CA.
cat > "$OUT/agent/client.ext" <<EOF
subjectAltName=URI:spiffe://safe-endpoint.local/tenant/tenant-a/agent/${AGENT_ID}
extendedKeyUsage=clientAuth
keyUsage=digitalSignature
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$OUT/agent/client.key" -out "$OUT/agent/client.csr" -nodes -subj "/CN=${AGENT_ID}" >/dev/null 2>&1
openssl x509 -req -in "$OUT/agent/client.csr" -CA "$OUT/pki/ca.pem" -CAkey "$OUT/pki/ca.key" -CAcreateserial \
  -out "$OUT/agent/client.pem" -days 7 -sha256 -extfile "$OUT/agent/client.ext" >/dev/null 2>&1

# A bootstrap enrollment token record for the enroll-flow test (single-use).
# ingest can load this at startup (lab-only).
TOKEN=$(openssl rand -hex 32)
TOKEN_HASH=$(printf '%s' "$TOKEN" | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n')
cat > "$OUT/ingest/bootstrap-token.json" <<EOF
{
  "token": "${TOKEN}",
  "record": {
    "token_hash_hex": "${TOKEN_HASH}",
    "tenant_id": "tenant-a",
    "env": "prod",
    "max_uses": 1,
    "uses": 0,
    "expires_at": 4102444800,
    "created_by": "lab-init"
  }
}
EOF

# VM bootstrap records used by the bounded lab's ingest startup.
for VM in 1 2; do
  VM_TOKEN=$(openssl rand -hex 32)
  VM_TOKEN_HASH=$(printf '%s' "$VM_TOKEN" | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n')
  cat > "$OUT/ingest/vm-token-${VM}.json" <<EOF
{
  "token": "${VM_TOKEN}",
  "record": {
    "token_hash_hex": "${VM_TOKEN_HASH}",
    "tenant_id": "tenant-a",
    "env": "prod",
    "max_uses": 1,
    "uses": 0,
    "expires_at": 4102444800,
    "created_by": "lab-init"
  }
}
EOF
done

# Pre-enrolled agent record matching the issued client cert (lab convenience).
cat > "$OUT/ingest/bootstrap-agent.json" <<EOF
{
  "agent_id": "${AGENT_ID}",
  "tenant_id": "tenant-a",
  "env": "prod",
  "hostname": "lab-agent",
  "os": "linux",
  "machine_id_hash": "lab",
  "cert_serial": "lab-bootstrap",
  "revoked": false
}
EOF

issue_control_plane
issue_ca_certs

# Second single-use enrollment token for the agent-enroll lab service, which
# exercises the real `agent enroll` -> `agent run` bootstrap path. The agent
# reads the plaintext token; ingest loads the hashed record.
ENROLL_TOKEN=$(openssl rand -hex 32)
ENROLL_TOKEN_HASH=$(printf '%s' "$ENROLL_TOKEN" | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n')
cat > "$OUT/ingest/enroll-token.json" <<EOF
{
  "token": "${ENROLL_TOKEN}",
  "record": {
    "token_hash_hex": "${ENROLL_TOKEN_HASH}",
    "tenant_id": "tenant-a",
    "env": "prod",
    "max_uses": 1,
    "uses": 0,
    "expires_at": 4102444800,
    "created_by": "lab-init"
  }
}
EOF
echo -n "$ENROLL_TOKEN" > "$OUT/ingest/enroll-agent-token"
chmod 600 "$OUT/ingest/enroll-agent-token"

# OIDC lab fixture: an ES256 (P-256) signing key whose public half is served
# as a JWKS document by the `jwks` nginx on the mgmt network. The private key
# stays in the lab state volume for the e2e runner's token minter; only the
# public JWK crosses into oidcstate (which is web-served).
echo "[lab-init] generating OIDC JWKS fixture..."
mkdir -p "$OUT/oidc" /oidc
keyctl oidc-keygen --key "$OUT/oidc/k1.pem" --kid lab-k1 > "$OUT/oidc/jwk-k1.json"
jq -n --argjson k "$(cat "$OUT/oidc/jwk-k1.json")" '{keys:[$k]}' > /oidc/jwks.json

touch "$OUT/.initialized"
echo "[lab-init] done."