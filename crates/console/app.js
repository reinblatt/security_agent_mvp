// Safe Endpoint approval console (§12.5).
//
// The passkey signs SHA-256("safe-endpoint/approve/v1\n" || payload_bytes)
// where payload_bytes are the *canonical* JobBody bytes returned by the API
// as `payload_b64`. We never re-serialize the job body in JS — the decoded
// view comes from the console WASM module run over those exact bytes.

const jobEl = document.getElementById('job');
const challengeEl = document.getElementById('challenge');
const statusEl = document.getElementById('status');
const jobIdEl = document.getElementById('jobId');
const envEl = document.getElementById('env');

const params = new URLSearchParams(location.search);
const pathMatch = location.pathname.match(/^\/jobs\/([^/]+)$/);
jobIdEl.value = params.get('id') || (pathMatch ? decodeURIComponent(pathMatch[1]) : '');
const tenantId = params.get('tenant_id') || '';
// Lab-mode identity fallback: the approval routes require an authenticated
// principal; in production the authenticating proxy supplies it via headers.
const principal = params.get('principal') || '';
function tenantQuery(extra = '') {
  const parts = [];
  if (tenantId) parts.push(`tenant_id=${encodeURIComponent(tenantId)}`);
  if (principal) parts.push(`principal=${encodeURIComponent(principal)}`);
  if (extra) parts.push(extra);
  return parts.length ? `?${parts.join('&')}` : '';
}

function setStatus(msg, cls = '') { statusEl.className = 'small ' + cls; statusEl.textContent = msg; }

function b64ToBytes(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64url(buf) {
  const bytes = new Uint8Array(buf); let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function bytesToB64(buf) {
  const bytes = new Uint8Array(buf); let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  return b64ToBytes(b64 + pad);
}
function hexToBytes(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
function hex(bytes) { return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join(''); }

// --- console WASM (plain WebAssembly ABI, no wasm-bindgen) -----------------

let wasm = null;
async function loadWasm() {
  if (wasm) return wasm;
  const bytes = await fetch('/console/console.wasm').then(r => {
    if (!r.ok) throw new Error(`console.wasm: HTTP ${r.status}`);
    return r.arrayBuffer();
  });
  const { instance } = await WebAssembly.instantiate(bytes, {});
  wasm = instance.exports;
  return wasm;
}

function wasmDecode(canonicalBytes) {
  const ex = wasm;
  const mem = () => new Uint8Array(ex.memory.buffer);
  const inPtr = ex.se_alloc(canonicalBytes.length);
  if (!inPtr) throw new Error('wasm alloc failed');
  mem().set(canonicalBytes, inPtr);
  const outLenPtr = ex.se_alloc(4); // usize is 4 bytes on wasm32
  const outPtr = ex.se_decode_job_body(inPtr, canonicalBytes.length, outLenPtr);
  // Read the length byte-wise — wasm u8 allocations have no alignment guarantee.
  const lenBytes = mem().slice(outLenPtr, outLenPtr + 4);
  const outLen = new DataView(lenBytes.buffer).getUint32(0, true);
  ex.se_free(inPtr, canonicalBytes.length);
  ex.se_free(outLenPtr, 4);
  if (!outPtr) throw new Error('wasm decode failed (invalid job body)');
  const bytes = mem().slice(outPtr, outPtr + outLen);
  ex.se_free(outPtr, outLen);
  return JSON.parse(new TextDecoder().decode(bytes));
}

// Decode the exact canonical payload bytes into the ApprovalView the
// approver sees. Falls back to the server-provided job_body object only if
// the WASM module is unavailable (dev without a wasm build).
async function decodePayload(payloadB64, fallbackBody) {
  try {
    await loadWasm();
    return wasmDecode(b64ToBytes(payloadB64));
  } catch (e) {
    setStatus(`WASM decode unavailable (${e.message}); showing server view`, 'warn');
    return fallbackBody;
  }
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

async function loadJob() {
  const id = jobIdEl.value.trim();
  if (!id) { setStatus('Missing job id', 'bad'); return; }
  setStatus('Loading job...');
  const r = await fetch(`/jobs/${encodeURIComponent(id)}/view${tenantQuery()}`);
  const j = await r.json();
  if (!r.ok) { jobEl.textContent = JSON.stringify(j, null, 2); setStatus('Failed to load job', 'bad'); return; }
  if (j.payload_b64) {
    const view = await decodePayload(j.payload_b64, j.job_body);
    jobEl.textContent = JSON.stringify(view, null, 2);
  } else {
    jobEl.textContent = JSON.stringify(j, null, 2);
  }
  setStatus(`Loaded job ${id} (${j.state || 'unknown'})`);
  return j;
}

async function loadChallenge() {
  const id = jobIdEl.value.trim();
  const r = await fetch(`/jobs/${encodeURIComponent(id)}/challenge${tenantQuery()}`);
  const j = await r.json();
  if (!r.ok) { challengeEl.textContent = JSON.stringify(j, null, 2); throw new Error(j.error || 'challenge failed'); }
  challengeEl.textContent = JSON.stringify({ ...j, job_body: '[decoded by console wasm]' }, null, 2);
  return j;
}

async function approve() {
  const id = jobIdEl.value.trim();
  if (!id) { setStatus('Missing job id', 'bad'); return; }
  try {
    setStatus('Loading challenge...');
    const ch = await loadChallenge();

    // Decode the exact canonical bytes the passkey will authorize and show
    // the approver precisely that (§12.5).
    const payloadBytes = b64ToBytes(ch.payload_b64);
    const view = await decodePayload(ch.payload_b64, ch.job_body);
    jobEl.textContent = JSON.stringify(view, null, 2);

    // Client-side check: recompute the challenge over the exact payload bytes.
    const prefix = new TextEncoder().encode('safe-endpoint/approve/v1\n');
    const msg = new Uint8Array(prefix.length + payloadBytes.length);
    msg.set(prefix, 0); msg.set(payloadBytes, prefix.length);
    const computed = hex(await sha256(msg));
    if (computed !== ch.challenge) {
      throw new Error(`challenge mismatch (client recomputed ${computed})`);
    }

    if (!window.PublicKeyCredential) {
      throw new Error('WebAuthn not available in this browser/context. Use a secure context and a configured platform/security key.');
    }

    setStatus('Requesting passkey assertion...');
    const publicKey = {
      challenge: hexToBytes(ch.challenge),
      rpId: ch.rp_id || undefined,
      userVerification: 'required',
      timeout: 60000,
      // Pin registered authenticators when the approver set provides them;
      // an empty list means discoverable/unregistered flow.
      allowCredentials: (ch.allow_credentials || []).map(c => ({
        type: 'public-key',
        id: b64urlToBytes(c.id)
      }))
    };
    const cred = await navigator.credentials.get({ publicKey });
    if (!cred) throw new Error('no credential returned');
    const response = cred.response;
    const approval = {
      approver_id: (document.getElementById('approverId').value || 'alice').trim(),
      key_id: cred.id,
      authenticator_data: bytesToB64url(response.authenticatorData),
      client_data_json: bytesToB64url(response.clientDataJSON),
      signature: bytesToB64url(response.signature)
    };

    setStatus('Submitting approval...');
    const r = await fetch(`/jobs/${encodeURIComponent(id)}/approve${tenantQuery()}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ assertions: [approval] })
    });
    const j = await r.json();
    if (!r.ok) { challengeEl.textContent = JSON.stringify(j, null, 2); throw new Error(j.error || 'approval failed'); }
    jobEl.textContent = JSON.stringify(j, null, 2);
    setStatus('Approved and signed. Envelope is ready for agent dispatch.', 'ok');
  } catch (e) {
    setStatus(String(e && e.message ? e.message : e), 'bad');
  }
}

// --- authenticator registration (§12.5) ------------------------------------
//
// `navigator.credentials.create()` produces an attestationObject containing
// the new credential's public key. We POST it to the API for parsing, then
// hand the raw object to the admin, who signs it into the approver set with
// `keyctl approver-add`. Nothing here grants approval rights by itself.

const regEl = document.getElementById('registration');
let lastAttestationB64 = null;

function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

document.getElementById('downloadAttestation').onclick = () => {
  if (!lastAttestationB64) return;
  const blob = new Blob(
    [JSON.stringify({ attestation_object_b64: lastAttestationB64 }, null, 2)],
    { type: 'application/json' }
  );
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'attestation.json';
  a.click();
  URL.revokeObjectURL(a.href);
};

async function register() {
  const approverId = (document.getElementById('regApproverId').value || '').trim();
  const userName = (document.getElementById('regUserName').value || approverId).trim();
  if (!approverId) { regEl.textContent = 'Approver ID is required.'; return; }
  if (!window.PublicKeyCredential) {
    regEl.textContent = 'WebAuthn not available in this browser/context.';
    return;
  }
  try {
    regEl.textContent = 'Loading RP config...';
    const cfg = await fetch('/console/webauthn').then(r => r.json());
    const algs = (cfg.pubkey_algs && cfg.pubkey_algs.length ? cfg.pubkey_algs : [-7, -8]);
    const publicKey = {
      challenge: randomBytes(32),
      rp: { id: cfg.rp_id || undefined, name: 'Safe Endpoint' },
      user: {
        id: randomBytes(16),
        name: userName,
        displayName: userName
      },
      pubKeyCredParams: algs.map(a => ({ type: 'public-key', alg: a })),
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'required',
        requireResidentKey: true,
        // Pin to the platform authenticator (Windows Hello / Touch ID) so
        // password-manager WebAuthn providers (1Password etc.) don't
        // intercept the ceremony.
        authenticatorAttachment: 'platform'
      },
      attestation: 'none',
      timeout: 60000
    };
    regEl.textContent = 'Follow the browser prompt to create a passkey...';
    const cred = await navigator.credentials.create({ publicKey });
    if (!cred) throw new Error('no credential returned');
    const attestationObject = cred.response.attestationObject;
    lastAttestationB64 = bytesToB64(attestationObject);
    document.getElementById('downloadAttestation').disabled = false;

    regEl.textContent = 'Parsing attestation...';
    const r = await fetch('/console/attestation', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ attestation_object_b64: lastAttestationB64 })
    });
    const parsed = await r.json();
    if (!r.ok) { regEl.textContent = JSON.stringify(parsed, null, 2); return; }
    parsed.approver_id = approverId;
    parsed.actions_hint = 'restart_service,apply_patch,... (set via keyctl approver-add --actions)';
    regEl.textContent = JSON.stringify(parsed, null, 2) +
      '\n\nDownload attestation.json, then run:\n' +
      '  keyctl approver-add --set approvers.signed.json --key keys/approver-set.json ' +
      '--attestation attestation.json --approver-id ' + approverId +
      ' --actions <csv> --envs <csv> --role <role> --out approvers.signed.json';
  } catch (e) {
    regEl.textContent = String(e && e.message ? e.message : e);
  }
}

document.getElementById('load').onclick = () => loadJob().catch(e => setStatus(String(e), 'bad'));
document.getElementById('approve').onclick = () => approve();
document.getElementById('register').onclick = () => register();
if (jobIdEl.value) loadJob().catch(e => setStatus(String(e), 'bad'));
