//! Wire types for the Safe Endpoint Agent control protocol.
//!
//! This crate contains **no I/O**. It defines the exact bytes that are signed
//! ([`Envelope`] + [`JobBody`]) and the pure helpers required to build and check
//! them. All cryptographic verification lives in the `crypto` crate; all policy
//! and trust decisions live in `trust`. Keeping the wire format here means the
//! agent and the servers can never disagree about what was signed.
//!
//! Design rules enforced by this module (see REBUILD_SPEC §9 and §17):
//! * We sign *exact bytes*. The payload is base64 of the canonical `JobBody`
//!   serialization produced once, by the signer; the agent verifies before it
//!   parses.
//! * There are **no floats** in any signed structure; timestamps are integers.
//! * All structs use `deny_unknown_fields` so extra attacker-controlled fields
//!   are rejected rather than silently ignored.
//! * `action` is an enum, not a free-form string, and `params` is parsed
//!   according to `action` so a mismatched params/action pair is rejected.

use serde::de;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod audit;
pub use audit::{AuditEntry, AuditUpload, GENESIS_HASH as AUDIT_GENESIS_HASH};

/// Envelope format version understood by this build.
pub const ENVELOPE_VERSION: u32 = 1;

/// Domain separation prefix for job-envelope signatures (§9.1).
pub const JOB_SIGNING_PREFIX: &[u8] = b"safe-endpoint/job/v1\n";

/// Domain separation prefix for human approval challenges (§9.3).
pub const APPROVE_SIGNING_PREFIX: &[u8] = b"safe-endpoint/approve/v1\n";

/// Maximum lifetime of a job envelope: `expires_at - issued_at <= 900` (§9.1).
pub const MAX_JOB_LIFETIME_SECS: i64 = 900;

/// Tolerated clock skew for `issued_at` in the agent's past (§9.4 step 3).
pub const CLOCK_SKEW_SECS: i64 = 120;

/// Envelope signature role that authorises the job body.
pub const ROLE_JOB_SIGNER: &str = "job-signer";

/// Errors raised while parsing or checking wire structures.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid base64: {0}")]
    Base64(String),
    #[error("invalid canonical JSON: {0}")]
    Json(String),
    #[error("unsupported envelope version {0}")]
    UnsupportedVersion(u32),
    #[error("envelope has no signatures")]
    NoSignatures,
    #[error("params do not match action {action}: {message}")]
    ParamsMismatch { action: String, message: String },
    #[error("envelope is malformed: {0}")]
    Malformed(String),
}

// ---------------------------------------------------------------------------
// Base64 helpers
// ---------------------------------------------------------------------------

/// Standard (padded) base64 used inside the JSON envelope for `payload`/`sig`.
pub fn b64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decode standard (padded) base64.
pub fn b64_decode(s: &str) -> Result<Vec<u8>, ProtoError> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| ProtoError::Base64(e.to_string()))
}

/// URL-safe, unpadded base64 used by WebAuthn (`authenticator_data`, etc.).
pub fn b64url_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode URL-safe, unpadded base64.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, ProtoError> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| ProtoError::Base64(e.to_string()))
}

/// `SHA-256(b"safe-endpoint/approve/v1\n" || payload_bytes)`.
pub fn approval_challenge(payload_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(APPROVE_SIGNING_PREFIX);
    h.update(payload_bytes);
    h.finalize().into()
}

/// The exact message that job-envelope signatures cover:
/// `b"safe-endpoint/job/v1\n" || payload_bytes`.
pub fn job_signing_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(JOB_SIGNING_PREFIX.len() + payload_bytes.len());
    msg.extend_from_slice(JOB_SIGNING_PREFIX);
    msg.extend_from_slice(payload_bytes);
    msg
}

// ---------------------------------------------------------------------------
// Enumerations
// ---------------------------------------------------------------------------

/// Signature algorithm identifier used on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigAlgorithm {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

impl SigAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            SigAlgorithm::Ed25519 => "ed25519",
            SigAlgorithm::MlDsa65 => "ml-dsa-65",
        }
    }
}

impl std::fmt::Display for SigAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The closed set of actions in v1 (§10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    DiagnoseHost,
    FetchFile,
    Inventory,
    VulnAssess,
    PatchHost,
    ApplyPatch,
    RollbackPatch,
    RestartService,
    DeployUpatch,
}

impl Action {
    /// Parse the closed action vocabulary used by MCP tools and policy files.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "diagnose_host" => Action::DiagnoseHost,
            "fetch_file" => Action::FetchFile,
            "inventory" => Action::Inventory,
            "vuln_assess" => Action::VulnAssess,
            "patch_host" => Action::PatchHost,
            "apply_patch" => Action::ApplyPatch,
            "rollback_patch" => Action::RollbackPatch,
            "restart_service" => Action::RestartService,
            "deploy_upatch" => Action::DeployUpatch,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Action::DiagnoseHost => "diagnose_host",
            Action::FetchFile => "fetch_file",
            Action::Inventory => "inventory",
            Action::VulnAssess => "vuln_assess",
            Action::PatchHost => "patch_host",
            Action::ApplyPatch => "apply_patch",
            Action::RollbackPatch => "rollback_patch",
            Action::RestartService => "restart_service",
            Action::DeployUpatch => "deploy_upatch",
        }
    }

    /// Whether this action mutates the host and therefore requires an
    /// independent human approval (§9.3, §10).
    pub fn is_mutating(self) -> bool {
        matches!(
            self,
            Action::PatchHost
                | Action::ApplyPatch
                | Action::RollbackPatch
                | Action::RestartService
                | Action::DeployUpatch
        )
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who requested the job (§12.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    AiAgent,
    System,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::Human => "human",
            PrincipalKind::AiAgent => "ai_agent",
            PrincipalKind::System => "system",
        }
    }
}

/// A requesting principal: `{ kind, id }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub kind: PrincipalKind,
    pub id: String,
}

// ---------------------------------------------------------------------------
// Typed action parameters (§10)
// ---------------------------------------------------------------------------

/// Scope for a `patch_host` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchScope {
    Security,
    All,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnoseParams {
    #[serde(default)]
    pub symptom: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchFileParams {
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryParams {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VulnAssessParams {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchHostParams {
    pub scope: PatchScope,
    /// Optional maintenance window end, unix seconds. Must be an integer.
    #[serde(default)]
    pub window: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyPatchParams {
    pub cve_id: String,
    pub packages: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackPatchParams {
    pub snapshot_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartServiceParams {
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployUpatchParams {
    /// Base64 of a manifest signed by the module-signer role. Caller-supplied
    /// manifests are never trusted; the agent re-verifies the signature.
    pub manifest: String,
}

/// Typed params. Serialized transparently (as the inner struct) so the wire
/// format is `"params": { ...action-specific... }`, exactly as §9.2 shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ActionParams {
    DiagnoseHost(DiagnoseParams),
    FetchFile(FetchFileParams),
    Inventory(InventoryParams),
    VulnAssess(VulnAssessParams),
    PatchHost(PatchHostParams),
    ApplyPatch(ApplyPatchParams),
    RollbackPatch(RollbackPatchParams),
    RestartService(RestartServiceParams),
    DeployUpatch(DeployUpatchParams),
}

impl ActionParams {
    pub fn action(&self) -> Action {
        match self {
            ActionParams::DiagnoseHost(_) => Action::DiagnoseHost,
            ActionParams::FetchFile(_) => Action::FetchFile,
            ActionParams::Inventory(_) => Action::Inventory,
            ActionParams::VulnAssess(_) => Action::VulnAssess,
            ActionParams::PatchHost(_) => Action::PatchHost,
            ActionParams::ApplyPatch(_) => Action::ApplyPatch,
            ActionParams::RollbackPatch(_) => Action::RollbackPatch,
            ActionParams::RestartService(_) => Action::RestartService,
            ActionParams::DeployUpatch(_) => Action::DeployUpatch,
        }
    }

    /// Parse `params` against the declared `action`, rejecting unknown fields
    /// and any params that belong to a different action.
    pub fn from_value(action: Action, value: serde_json::Value) -> Result<Self, ProtoError> {
        fn mismatch(action: Action, message: impl Into<String>) -> ProtoError {
            ProtoError::ParamsMismatch {
                action: action.as_str().to_string(),
                message: message.into(),
            }
        }

        fn object(
            action: Action,
            value: serde_json::Value,
            allowed: &[&str],
        ) -> Result<serde_json::Map<String, serde_json::Value>, ProtoError> {
            let object = value
                .as_object()
                .ok_or_else(|| mismatch(action, "params must be an object"))?
                .clone();
            if let Some(field) = object
                .keys()
                .find(|field| !allowed.contains(&field.as_str()))
            {
                return Err(mismatch(action, format!("unknown field: {field}")));
            }
            Ok(object)
        }

        fn required_string(
            action: Action,
            object: &serde_json::Map<String, serde_json::Value>,
            field: &str,
        ) -> Result<String, ProtoError> {
            object
                .get(field)
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| mismatch(action, format!("{field} must be a string")))
        }

        fn optional_i64(
            action: Action,
            object: &serde_json::Map<String, serde_json::Value>,
            field: &str,
        ) -> Result<Option<i64>, ProtoError> {
            match object.get(field) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(value) => value
                    .as_i64()
                    .map(Some)
                    .ok_or_else(|| mismatch(action, format!("{field} must be an integer"))),
            }
        }

        Ok(match action {
            Action::DiagnoseHost => {
                let object = object(action, value, &["symptom"])?;
                let symptom = match object.get("symptom") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(value) => Some(
                        value
                            .as_str()
                            .map(str::to_string)
                            .ok_or_else(|| mismatch(action, "symptom must be a string"))?,
                    ),
                };
                ActionParams::DiagnoseHost(DiagnoseParams { symptom })
            }
            Action::FetchFile => {
                let object = object(action, value, &["path"])?;
                ActionParams::FetchFile(FetchFileParams {
                    path: required_string(action, &object, "path")?,
                })
            }
            Action::Inventory => {
                object(action, value, &[])?;
                ActionParams::Inventory(InventoryParams {})
            }
            Action::VulnAssess => {
                object(action, value, &[])?;
                ActionParams::VulnAssess(VulnAssessParams {})
            }
            Action::PatchHost => {
                let object = object(action, value, &["scope", "window"])?;
                let scope = match required_string(action, &object, "scope")?.as_str() {
                    "security" => PatchScope::Security,
                    "all" => PatchScope::All,
                    _ => return Err(mismatch(action, "scope must be security or all")),
                };
                ActionParams::PatchHost(PatchHostParams {
                    scope,
                    window: optional_i64(action, &object, "window")?,
                })
            }
            Action::ApplyPatch => {
                let object = object(action, value, &["cve_id", "packages"])?;
                let packages = object
                    .get("packages")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| mismatch(action, "packages must be an array"))?
                    .iter()
                    .map(|package| {
                        package
                            .as_str()
                            .map(str::to_string)
                            .ok_or_else(|| mismatch(action, "packages must contain strings"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                ActionParams::ApplyPatch(ApplyPatchParams {
                    cve_id: required_string(action, &object, "cve_id")?,
                    packages,
                })
            }
            Action::RollbackPatch => {
                let object = object(action, value, &["snapshot_id"])?;
                ActionParams::RollbackPatch(RollbackPatchParams {
                    snapshot_id: required_string(action, &object, "snapshot_id")?,
                })
            }
            Action::RestartService => {
                let object = object(action, value, &["name"])?;
                ActionParams::RestartService(RestartServiceParams {
                    name: required_string(action, &object, "name")?,
                })
            }
            Action::DeployUpatch => {
                let object = object(action, value, &["manifest"])?;
                ActionParams::DeployUpatch(DeployUpatchParams {
                    manifest: required_string(action, &object, "manifest")?,
                })
            }
        })
    }
}

// ---------------------------------------------------------------------------
// JobBody (§9.2)
// ---------------------------------------------------------------------------

/// The signed job payload. Field order here defines the canonical byte order
/// produced by `serde_json`; the signer serializes once and the agent verifies
/// the exact received bytes before parsing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JobBody {
    pub job_id: String,
    pub nonce: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub action: Action,
    pub params: ActionParams,
    pub issued_at: i64,
    pub expires_at: i64,
    pub requested_by: Principal,
    pub on_behalf_of: Option<String>,
    pub policy_version: u64,
    pub trust_version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJobBody {
    job_id: String,
    nonce: String,
    tenant_id: String,
    agent_id: String,
    action: Action,
    params: serde_json::Value,
    issued_at: i64,
    expires_at: i64,
    requested_by: Principal,
    #[serde(default)]
    on_behalf_of: Option<String>,
    policy_version: u64,
    trust_version: u64,
}

impl<'de> Deserialize<'de> for JobBody {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawJobBody::deserialize(deserializer)?;
        let params = ActionParams::from_value(raw.action, raw.params).map_err(de::Error::custom)?;
        Ok(JobBody {
            job_id: raw.job_id,
            nonce: raw.nonce,
            tenant_id: raw.tenant_id,
            agent_id: raw.agent_id,
            action: raw.action,
            params,
            issued_at: raw.issued_at,
            expires_at: raw.expires_at,
            requested_by: raw.requested_by,
            on_behalf_of: raw.on_behalf_of,
            policy_version: raw.policy_version,
            trust_version: raw.trust_version,
        })
    }
}

impl JobBody {
    /// Canonical bytes are produced exactly once, on the signer.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        // Serialization of a struct with an owned, already-validated body
        // cannot fail except for programmer error (e.g. map with non-string
        // keys, which we never use). Still avoid panicking in the hot path.
        serde_json::to_vec(self).expect("JobBody serialization is infallible")
    }

    /// Parse canonical bytes. Callers MUST have verified the envelope signature
    /// over these exact bytes first.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        serde_json::from_slice(bytes).map_err(|e| ProtoError::Json(e.to_string()))
    }

    /// The message covered by the `job-signer` envelope signatures.
    pub fn signing_message(&self) -> Vec<u8> {
        job_signing_message(&self.canonical_bytes())
    }

    /// The WebAuthn challenge bound to this payload (§9.3).
    pub fn approval_challenge_from(&self) -> [u8; 32] {
        approval_challenge(&self.canonical_bytes())
    }

    /// Structural validation independent of any signature. Returns a
    /// machine-readable reason string on failure.
    pub fn validate_structure(&self) -> Result<(), &'static str> {
        if self.job_id.len() != 32 || !self.job_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("bad_job_id");
        }
        if self.nonce.len() != 32 || !self.nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("bad_nonce");
        }
        if self.params.action() != self.action {
            return Err("param_invalid");
        }
        if self.expires_at <= self.issued_at {
            return Err("expired");
        }
        if self.expires_at - self.issued_at > MAX_JOB_LIFETIME_SECS {
            return Err("expired");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Envelope (§9.1)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeSignature {
    pub role: String,
    pub alg: SigAlgorithm,
    pub key_id: String,
    /// base64 (standard) of the raw signature bytes.
    pub sig: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub approver_id: String,
    pub key_id: String,
    /// base64url of `authenticatorData`.
    pub authenticator_data: String,
    /// base64url of the raw `clientDataJSON` bytes.
    pub client_data_json: String,
    /// base64url of the WebAuthn assertion signature.
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub envelope_version: u32,
    /// base64 (standard) of the canonical `JobBody` bytes.
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
    pub approvals: Vec<Approval>,
}

impl Envelope {
    /// Decode the canonical payload bytes that were signed.
    pub fn payload_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        b64_decode(&self.payload)
    }

    /// Verify the envelope version is one we understand.
    pub fn check_version(&self) -> Result<(), ProtoError> {
        if self.envelope_version != ENVELOPE_VERSION {
            return Err(ProtoError::UnsupportedVersion(self.envelope_version));
        }
        Ok(())
    }

    /// The exact message that job-envelope signatures cover.
    pub fn signing_message(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(job_signing_message(&self.payload_bytes()?))
    }

    /// Signatures for a given role.
    pub fn signatures_with_role<'a>(
        &'a self,
        role: &'a str,
    ) -> impl Iterator<Item = &'a EnvelopeSignature> + 'a {
        self.signatures.iter().filter(move |s| s.role == role)
    }

    /// Parse the payload into a `JobBody`. Caller must verify signatures first.
    pub fn job_body(&self) -> Result<JobBody, ProtoError> {
        JobBody::from_canonical_bytes(&self.payload_bytes()?)
    }
}

// ---------------------------------------------------------------------------
// Agent <-> ingest job dispatch wire types (§11)
// ---------------------------------------------------------------------------

/// Response to `GET /agent/jobs`: envelopes dispatched to this agent.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentJobs {
    pub agent_id: String,
    pub tenant_id: String,
    pub jobs: Vec<Envelope>,
}

/// Result of executing (or refusing) one job, posted to `POST /agent/result`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobResultReport {
    pub job_id: String,
    pub action: Action,
    /// `succeeded`, `failed`, or `refused`.
    pub decision: String,
    #[serde(default)]
    pub reason: Option<String>,
    /// hex SHA-256 of the canonical result JSON, when a result exists.
    #[serde(default)]
    pub result_digest: Option<String>,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
}

/// Control-plane -> ingest dispatch request (lab shim, token-guarded).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchRequest {
    pub agent_id: String,
    pub envelope: Envelope,
}

/// `POST /admin/enrollment-tokens` (ingest control plane): mint a single-use
/// class enrollment token. `created_by` is stamped by the API from the
/// authenticated principal — ingest trusts the control-plane channel, not
/// the field, for authorization.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTokenRequest {
    pub tenant_id: String,
    pub env: String,
    pub max_uses: u32,
    /// Token lifetime in seconds from creation.
    pub ttl_secs: i64,
    pub created_by: String,
}

/// `POST /admin/agents/revoke` (ingest control plane).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminRevokeRequest {
    pub agent_id: String,
}

/// `POST /enroll` response: enrollment record plus the issued client cert
/// chain (leaf + CA) in PEM. (The request type is `pki::EnrollmentRequest`,
/// which is already the shared wire shape.)
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub env: String,
    pub cert_serial: String,
    pub cert_chain_pem: String,
    pub trust_bundle: String,
}

/// `POST /agent/renew` request (mTLS): a fresh CSR, typically for the same key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    pub csr_pem: String,
}

/// `POST /agent/renew` response: new cert chain under the same SPIFFE identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub cert_serial: String,
    pub cert_chain_pem: String,
}

/// One module-rollout outcome reported by an agent
/// (`POST /agent/module-report`, §11 Phase 7).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleStatus {
    pub name: String,
    /// Version evaluated this cycle: the adopted version on success/uptodate,
    /// or the candidate version that failed verification/health check.
    pub version: String,
    /// `ok` or `failed`.
    pub outcome: String,
    #[serde(default)]
    pub detail: Option<String>,
}

/// Batch of module outcomes from one agent update-check cycle.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleReport {
    pub modules: Vec<ModuleStatus>,
}

/// Aggregated per-(agent, module, version) rollout counters, served to the
/// control plane by `GET /module-stats` (mTLS control-plane SAN gate).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleStat {
    pub agent_id: String,
    pub name: String,
    pub version: String,
    pub total: u64,
    pub failures: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(action: Action, params: ActionParams) -> JobBody {
        JobBody {
            job_id: "0123456789abcdef0123456789abcdef".into(),
            nonce: "fedcba9876543210fedcba9876543210".into(),
            tenant_id: "tenant-a".into(),
            agent_id: "AGENT%0000000000000000000000".into(),
            action,
            params,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_500,
            requested_by: Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai-1".into(),
            },
            on_behalf_of: Some("alice".into()),
            policy_version: 3,
            trust_version: 7,
        }
    }

    #[test]
    fn roundtrip_and_canonical_bytes() {
        let b = body(
            Action::RestartService,
            ActionParams::RestartService(RestartServiceParams {
                name: "nginx".into(),
            }),
        );
        let bytes = b.canonical_bytes();
        let parsed = JobBody::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(b, parsed);
        // canonical bytes must be stable across re-serialization
        assert_eq!(bytes, parsed.canonical_bytes());
    }

    #[test]
    fn params_action_must_match() {
        // Declare restart_service but feed fetch_file params.
        let mut value = serde_json::to_value(body(
            Action::RestartService,
            ActionParams::RestartService(RestartServiceParams {
                name: "nginx".into(),
            }),
        ))
        .unwrap();
        value["params"] = serde_json::json!({ "path": "/etc/passwd" });
        let err = serde_json::from_value::<JobBody>(value).unwrap_err();
        assert!(err.to_string().contains("params do not match"));
    }

    #[test]
    fn unknown_fields_rejected() {
        let mut value = serde_json::to_value(body(
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
        ))
        .unwrap();
        value["evil"] = serde_json::json!(true);
        assert!(serde_json::from_value::<JobBody>(value).is_err());

        let mut value = serde_json::to_value(body(
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
        ))
        .unwrap();
        value["params"]["evil"] = serde_json::json!(true);
        assert!(serde_json::from_value::<JobBody>(value).is_err());
    }

    #[test]
    fn floats_rejected_in_integer_fields() {
        let mut value = serde_json::to_value(body(
            Action::PatchHost,
            ActionParams::PatchHost(PatchHostParams {
                scope: PatchScope::Security,
                window: Some(1_700_000_900),
            }),
        ))
        .unwrap();
        value["issued_at"] = serde_json::json!(1.5);
        assert!(serde_json::from_value::<JobBody>(value).is_err());
    }

    #[test]
    fn lifetime_enforced() {
        let mut b = body(
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
        );
        b.expires_at = b.issued_at + MAX_JOB_LIFETIME_SECS + 1;
        assert_eq!(b.validate_structure(), Err("expired"));
    }

    #[test]
    fn challenge_is_deterministic() {
        let b = body(
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
        );
        assert_eq!(b.approval_challenge_from(), b.approval_challenge_from());
        assert_ne!(b.approval_challenge_from(), [0u8; 32]);
    }

    #[test]
    fn mutating_classification() {
        assert!(!Action::DiagnoseHost.is_mutating());
        assert!(!Action::FetchFile.is_mutating());
        assert!(!Action::Inventory.is_mutating());
        assert!(!Action::VulnAssess.is_mutating());
        assert!(Action::PatchHost.is_mutating());
        assert!(Action::ApplyPatch.is_mutating());
        assert!(Action::RollbackPatch.is_mutating());
        assert!(Action::RestartService.is_mutating());
        assert!(Action::DeployUpatch.is_mutating());
    }
}
