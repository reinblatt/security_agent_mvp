//! Trust metadata: roots, role key sets, approver sets, and policy bundles.
//!
//! All of these are signed artifacts. The agent accepts:
//! * a **root** only if it is signed by a threshold of the *current* root and is
//!   self-consistent (a TUF-style update, §6.3);
//! * role metadata (job-signer keys, approver set, policy) only if signed by a
//!   threshold of the role as declared by the current root;
//! * job envelopes only if signed by the current `job-signer` role, with **both**
//!   Ed25519 and ML-DSA-65 (§9.4 step 1, §6.1).
//!
//! There is deliberately no I/O in this crate; callers load bytes and hand them
//! in. Nothing here reads keys from environment variables (§17 lesson 9).

use proto::{Action, Envelope, PatchScope, SigAlgorithm};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

mod checkpoint;
pub use checkpoint::{merkle_root, AuditCheckpoint, SignedCheckpoint, CHECKPOINT_SIGNING_PREFIX};

mod rollout;
pub use rollout::{
    agent_bucket_permille, error_rate_permille, should_halt_canary, Ring, RolloutDecision,
    RolloutPlan, TargetKind, TargetRelease, TargetsMetadata,
};

mod upatch;
pub use upatch::{verify_upatch_manifest, UpatchManifest};

/// Domain separation prefix for all metadata signatures.
pub const META_SIGNING_PREFIX: &[u8] = b"safe-endpoint/meta/v1\n";

// Role names (§6.3).
pub const ROLE_ROOT: &str = "root";
pub const ROLE_JOB_SIGNER: &str = "job-signer";
pub const ROLE_TLS_CA: &str = "tls-ca";
pub const ROLE_MODULE_SIGNER: &str = "module-signer";
pub const ROLE_APPROVER_SET: &str = "approver-set";
pub const ROLE_POLICY: &str = "policy";
pub const ROLE_AUDIT_CHECKPOINT: &str = "audit-checkpoint";

#[derive(Debug, Error)]
pub enum TrustError {
    #[error("metadata is malformed: {0}")]
    Malformed(String),
    #[error("base64: {0}")]
    Base64(String),
    #[error("metadata signature verification failed for role {0}")]
    BadSignature(String),
    #[error("role {role} below threshold: {have} valid of {need} required")]
    Threshold { role: String, have: u32, need: u32 },
    #[error("root metadata expired")]
    Expired,
    #[error("root update version {new} is not greater than current {current}")]
    StaleRoot { new: u64, current: u64 },
    #[error("approver {0} is not authorized for this action/env")]
    ApproverNotAuthorized(String),
    #[error("policy denies action {0}")]
    PolicyDenied(String),
    #[error("unknown role {0}")]
    UnknownRole(String),
}

fn metadata_message(payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(META_SIGNING_PREFIX.len() + payload.len());
    m.extend_from_slice(META_SIGNING_PREFIX);
    m.extend_from_slice(payload);
    m
}

// ---------------------------------------------------------------------------
// Signed metadata envelope
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataSignature {
    pub role: String,
    pub alg: SigAlgorithm,
    pub key_id: String,
    /// base64 (standard) of the raw signature.
    pub sig: String,
}

/// A signed, opaque payload. The payload is base64 of the canonical bytes that
/// were signed; signatures cover `META_SIGNING_PREFIX || payload_bytes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMetadata {
    pub payload: String,
    pub signatures: Vec<MetadataSignature>,
}

impl SignedMetadata {
    pub fn payload_bytes(&self) -> Result<Vec<u8>, TrustError> {
        proto::b64_decode(&self.payload).map_err(|e| TrustError::Base64(e.to_string()))
    }

    pub fn message(&self) -> Result<Vec<u8>, TrustError> {
        Ok(metadata_message(&self.payload_bytes()?))
    }

    pub fn parse<T: DeserializeOwned>(&self) -> Result<T, TrustError> {
        serde_json::from_slice(&self.payload_bytes()?)
            .map_err(|e| TrustError::Malformed(e.to_string()))
    }

    /// Serialize + hybrid-sign `value` under `role` with one or more hybrid keys.
    pub fn sign<T: Serialize>(
        value: &T,
        role: &str,
        keys: &[crypto::HybridSecretKey],
    ) -> Result<Self, TrustError> {
        let payload =
            serde_json::to_vec(value).map_err(|e| TrustError::Malformed(e.to_string()))?;
        let message = metadata_message(&payload);
        let mut signatures = Vec::new();
        for key in keys {
            for hs in key.sign(&message) {
                signatures.push(MetadataSignature {
                    role: role.to_string(),
                    alg: hs.alg,
                    key_id: hs.key_id,
                    sig: proto::b64_encode(&hs.sig),
                });
            }
        }
        Ok(Self {
            payload: proto::b64_encode(&payload),
            signatures,
        })
    }
}

// ---------------------------------------------------------------------------
// Role key sets
// ---------------------------------------------------------------------------

/// One logical (hybrid) signing key belonging to a role. `key_id` is the
/// Ed25519-derived logical identity; both public keys must be present because
/// hybrid signatures require both algorithms to verify (§6.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleKey {
    pub key_id: String,
    /// base64 Ed25519 public key (32 bytes).
    pub ed25519: String,
    /// base64 ML-DSA-65 public key.
    pub ml_dsa: String,
}

impl RoleKey {
    pub fn from_hybrid(public: &crypto::HybridPublicKey) -> Self {
        Self {
            key_id: public.ed25519.key_id(),
            ed25519: proto::b64_encode(&public.ed25519.to_bytes()),
            ml_dsa: proto::b64_encode(&public.ml_dsa.to_bytes()),
        }
    }
}

/// A role's keys and signing threshold, expressed in **logical signers** (a
/// hybrid key counts once when both its Ed25519 and ML-DSA signatures verify).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleKeys {
    pub threshold: u32,
    pub keys: Vec<RoleKey>,
}

impl RoleKeys {
    pub fn single_hybrid(public: &crypto::HybridPublicKey) -> Self {
        Self {
            threshold: 1,
            keys: vec![RoleKey::from_hybrid(public)],
        }
    }

    /// Count logical signers whose Ed25519 *and* ML-DSA signatures verify.
    pub fn count_valid(&self, role: &str, message: &[u8], sigs: &[MetadataSignature]) -> u32 {
        let mut valid = 0u32;
        for key in &self.keys {
            let ed_pub = match proto::b64_decode(&key.ed25519) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let ed_ok = sigs.iter().any(|s| {
                s.role == role
                    && s.alg == SigAlgorithm::Ed25519
                    && s.key_id == key.key_id
                    && proto::b64_decode(&s.sig)
                        .ok()
                        .map(|sig| {
                            crypto::verify_one(SigAlgorithm::Ed25519, &ed_pub, message, &sig)
                                .is_ok()
                        })
                        .unwrap_or(false)
            });
            if !ed_ok {
                continue;
            }
            let ml_pub = match proto::b64_decode(&key.ml_dsa) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let ml_id = crypto::key_id(&ml_pub);
            let ml_ok = sigs.iter().any(|s| {
                s.role == role
                    && s.alg == SigAlgorithm::MlDsa65
                    && s.key_id == ml_id
                    && proto::b64_decode(&s.sig)
                        .ok()
                        .map(|sig| {
                            crypto::verify_one(SigAlgorithm::MlDsa65, &ml_pub, message, &sig)
                                .is_ok()
                        })
                        .unwrap_or(false)
            });
            if ml_ok {
                valid += 1;
            }
        }
        valid
    }

    pub fn verify(
        &self,
        role: &str,
        message: &[u8],
        sigs: &[MetadataSignature],
    ) -> Result<(), TrustError> {
        let have = self.count_valid(role, message, sigs);
        if self.threshold == 0 || have < self.threshold {
            return Err(TrustError::Threshold {
                role: role.to_string(),
                have,
                need: self.threshold,
            });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Root metadata (§6.3)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootMetadata {
    pub version: u64,
    /// Unix seconds.
    pub expires_at: i64,
    /// Role name -> keys. Must include at least `root`.
    pub roles: BTreeMap<String, RoleKeys>,
    /// Hex SHA-256 of the DER SPKI of each acceptable ingest TLS cert chain
    /// certificate (primary + backup pins, §7.2).
    pub tls_spki_pins: Vec<String>,
}

impl RootMetadata {
    pub fn role(&self, name: &str) -> Result<&RoleKeys, TrustError> {
        self.roles
            .get(name)
            .ok_or_else(|| TrustError::UnknownRole(name.to_string()))
    }

    pub fn tls_spki_pins(&self) -> &[String] {
        &self.tls_spki_pins
    }

    /// Verify this root is self-signed by a threshold of its own `root` role and
    /// is not expired.
    pub fn verify_self(&self, signed: &SignedMetadata, now: i64) -> Result<(), TrustError> {
        if now > self.expires_at {
            return Err(TrustError::Expired);
        }
        let root_keys = self.role(ROLE_ROOT)?;
        root_keys.verify(ROLE_ROOT, &signed.message()?, &signed.signatures)
    }
}

// ---------------------------------------------------------------------------
// Trust store: current root + update rules
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Trust {
    root: RootMetadata,
}

impl Trust {
    /// Bootstrap from the agent's embedded/initial root. Verifies self-signature
    /// and expiry at `now`; fails closed otherwise (§7.2).
    pub fn new(initial: &SignedMetadata, now: i64) -> Result<Self, TrustError> {
        let root: RootMetadata = initial.parse()?;
        root.verify_self(initial, now)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &RootMetadata {
        &self.root
    }

    /// Accept a root update only if it is signed by a threshold of the *current*
    /// root, self-signed by a threshold of the *new* root, has a strictly higher
    /// version, and is unexpired.
    pub fn accept_root_update(
        &mut self,
        update: &SignedMetadata,
        now: i64,
    ) -> Result<(), TrustError> {
        let new_root: RootMetadata = update.parse()?;
        if now > new_root.expires_at {
            return Err(TrustError::Expired);
        }
        if new_root.version <= self.root.version {
            return Err(TrustError::StaleRoot {
                new: new_root.version,
                current: self.root.version,
            });
        }
        // Old root must authorize the update.
        let old_root_keys = self.root.role(ROLE_ROOT)?.clone();
        old_root_keys.verify(ROLE_ROOT, &update.message()?, &update.signatures)?;
        // New root must be self-consistent.
        new_root.verify_self(update, now)?;
        self.root = new_root;
        Ok(())
    }

    /// Verify a role's metadata against the current root and return its payload.
    pub fn verify_role_metadata(
        &self,
        role: &str,
        signed: &SignedMetadata,
    ) -> Result<Vec<u8>, TrustError> {
        let keys = self.root.role(role)?;
        keys.verify(role, &signed.message()?, &signed.signatures)?;
        signed.payload_bytes()
    }

    pub fn approver_set(&self, signed: &SignedMetadata) -> Result<ApproverSet, TrustError> {
        let bytes = self.verify_role_metadata(ROLE_APPROVER_SET, signed)?;
        serde_json::from_slice(&bytes).map_err(|e| TrustError::Malformed(e.to_string()))
    }

    pub fn policy_bundle(&self, signed: &SignedMetadata) -> Result<PolicyBundle, TrustError> {
        let bytes = self.verify_role_metadata(ROLE_POLICY, signed)?;
        serde_json::from_slice(&bytes).map_err(|e| TrustError::Malformed(e.to_string()))
    }

    /// Verify the job-envelope signatures for role `job-signer` (§9.4 step 1).
    /// Returns the exact payload bytes that were signed.
    pub fn verify_envelope_job_signatures(
        &self,
        envelope: &Envelope,
    ) -> Result<Vec<u8>, TrustError> {
        envelope
            .check_version()
            .map_err(|e| TrustError::Malformed(e.to_string()))?;
        let payload = envelope
            .payload_bytes()
            .map_err(|e| TrustError::Malformed(e.to_string()))?;
        let message = proto::job_signing_message(&payload);
        let sigs: Vec<MetadataSignature> = envelope
            .signatures
            .iter()
            .map(|s| MetadataSignature {
                role: s.role.clone(),
                alg: s.alg,
                key_id: s.key_id.clone(),
                sig: s.sig.clone(),
            })
            .collect();
        let keys = self.root.role(ROLE_JOB_SIGNER)?;
        keys.verify(ROLE_JOB_SIGNER, &message, &sigs)?;
        Ok(payload)
    }

    pub fn verify_role_message(
        &self,
        role: &str,
        message: &[u8],
        sigs: &[MetadataSignature],
    ) -> Result<(), TrustError> {
        let keys = self.root.role(role)?;
        keys.verify(role, message, sigs)
    }
}

// ---------------------------------------------------------------------------
// Approver set (§9.3, §6.3)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approver {
    pub approver_id: String,
    /// Logical key id = hex(SHA-256(public_key))[..16].
    pub key_id: String,
    /// WebAuthn algorithm: `es256` or `eddsa`.
    pub alg: String,
    /// base64 public key (SEC1 for ES256, raw 32 bytes for EdDSA).
    pub public_key: String,
    /// base64url WebAuthn credential ID from attestation, when this approver
    /// is a registered authenticator. Used to pin `allowCredentials` in the
    /// approval challenge; the cryptographic binding is the public key
    /// (each credential has a unique key pair). Absent for lab/simulated
    /// approvers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// Actions this approver may approve.
    pub actions: Vec<Action>,
    /// Environments this approver may approve in (`*` = all).
    pub envs: Vec<String>,
    /// Role label for UI/audit (e.g. `admin`, `security`).
    pub role: String,
}

impl Approver {
    pub fn webauthn_key(&self) -> Result<crypto::WebAuthnPublicKey, TrustError> {
        let bytes =
            proto::b64_decode(&self.public_key).map_err(|e| TrustError::Base64(e.to_string()))?;
        crypto::WebAuthnPublicKey::from_alg_and_bytes(&self.alg, &bytes)
            .map_err(|e| TrustError::Malformed(e.to_string()))
    }

    pub fn may_approve(&self, action: Action, env: &str) -> bool {
        self.actions.contains(&action) && (self.envs.iter().any(|e| e == "*" || e == env))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverSet {
    pub version: u64,
    pub tenant_id: String,
    pub approvers: Vec<Approver>,
    /// Per-environment required number of distinct valid approvers (default 1).
    #[serde(default)]
    pub env_thresholds: BTreeMap<String, u32>,
    /// WebAuthn RP ID expected in `authenticatorData[0..32]`.
    pub rp_id: String,
    /// Console origin expected in `clientDataJSON.origin`.
    pub origin: String,
}

impl ApproverSet {
    pub fn approver(&self, approver_id: &str) -> Option<&Approver> {
        self.approvers.iter().find(|a| a.approver_id == approver_id)
    }

    pub fn threshold_for(&self, env: &str) -> u32 {
        self.env_thresholds.get(env).copied().unwrap_or(1).max(1)
    }
}

// ---------------------------------------------------------------------------
// Policy bundle (§6.3, §12)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundle {
    pub version: u64,
    pub tenant_id: String,
    pub env: String,
    pub allowed_actions: Vec<Action>,
    /// Service names permitted for `restart_service`.
    pub allowed_services: Vec<String>,
    /// Allowed `fetch_file` paths. A trailing `/*` matches a directory subtree
    /// (e.g. `/var/log/*`). Exact entries otherwise.
    pub allowed_files: Vec<String>,
    /// Patch scopes permitted for `patch_host`.
    pub allowed_patch_scopes: Vec<PatchScope>,
    /// Set of package names callers may `apply_patch`/`rollback_patch`.
    /// Empty means "any package in the mirror".
    #[serde(default)]
    pub allowed_packages: Vec<String>,
}

impl PolicyBundle {
    pub fn action_allowed(&self, action: Action) -> bool {
        self.allowed_actions.contains(&action)
    }

    pub fn service_allowed(&self, name: &str) -> bool {
        self.allowed_services.iter().any(|s| s == name)
    }

    /// Reject path traversal and require an exact/prefix-allowlisted absolute
    /// path with no `..` segments. Uses the platform path separator so this is
    /// correct on Linux (deployment) and Windows (development/CI).
    pub fn file_allowed(&self, path: &str) -> bool {
        // Accept POSIX absolute paths (the deployment form, and what signed
        // policies use) as well as native absolute paths for dev/CI hosts.
        if !path.starts_with('/') && !std::path::Path::new(path).is_absolute() {
            return false;
        }
        if path.split(['/', '\\']).any(|seg| seg == "..") {
            return false;
        }
        self.allowed_files.iter().any(|pattern| {
            if let Some(prefix) = pattern.strip_suffix("/*") {
                path == prefix
                    || path.starts_with(&format!("{prefix}/"))
                    || path.starts_with(&format!("{prefix}\\"))
            } else {
                pattern == path
            }
        })
    }

    pub fn patch_scope_allowed(&self, scope: PatchScope) -> bool {
        self.allowed_patch_scopes.contains(&scope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hybrid() -> crypto::HybridSecretKey {
        crypto::HybridSecretKey::generate()
    }

    fn root_for(keys: &[&crypto::HybridSecretKey], threshold: u32, version: u64) -> SignedMetadata {
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys {
                threshold,
                keys: keys
                    .iter()
                    .map(|k| RoleKey::from_hybrid(&k.public_key()))
                    .collect(),
            },
        );
        let root = RootMetadata {
            version,
            expires_at: 4_000_000_000,
            roles,
            tls_spki_pins: vec!["aa".into()],
        };
        let secret: Vec<crypto::HybridSecretKey> = keys.iter().map(|k| (*k).clone()).collect();
        SignedMetadata::sign(&root, ROLE_ROOT, &secret).unwrap()
    }

    #[test]
    fn root_self_verifies() {
        let k = hybrid();
        let signed = root_for(&[&k], 1, 1);
        let root = Trust::new(&signed, 1_700_000_000).unwrap();
        assert_eq!(root.root().version, 1);
    }

    #[test]
    fn root_requires_threshold() {
        let a = hybrid();
        let b = hybrid();
        // Declare threshold 2 but only sign with one key.
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys {
                threshold: 2,
                keys: vec![
                    RoleKey::from_hybrid(&a.public_key()),
                    RoleKey::from_hybrid(&b.public_key()),
                ],
            },
        );
        let root = RootMetadata {
            version: 1,
            expires_at: 4_000_000_000,
            roles,
            tls_spki_pins: vec![],
        };
        let signed = SignedMetadata::sign(&root, ROLE_ROOT, &[a]).unwrap();
        assert!(matches!(
            Trust::new(&signed, 1_700_000_000),
            Err(TrustError::Threshold { .. })
        ));
    }

    #[test]
    fn root_update_rules() {
        let old = hybrid();
        let new = hybrid();
        let mut trust = Trust::new(&root_for(&[&old], 1, 1), 1_700_000_000).unwrap();

        // Lower version rejected.
        let stale = root_for(&[&old], 1, 1);
        assert!(matches!(
            trust.accept_root_update(&stale, 1_700_000_000),
            Err(TrustError::StaleRoot { .. })
        ));

        // Update must be signed by OLD root. Sign v2 with only the new key -> fails.
        let not_by_old = root_for(&[&new], 1, 2);
        assert!(trust
            .accept_root_update(&not_by_old, 1_700_000_000)
            .is_err());

        // Proper TUF rotation: new root signed by old AND self-signed by new.
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&new.public_key()),
        );
        let new_root = RootMetadata {
            version: 2,
            expires_at: 4_000_000_000,
            roles,
            tls_spki_pins: vec!["bb".into()],
        };
        let signed =
            SignedMetadata::sign(&new_root, ROLE_ROOT, &[old.clone(), new.clone()]).unwrap();
        trust.accept_root_update(&signed, 1_700_000_000).unwrap();
        assert_eq!(trust.root().version, 2);
        assert_eq!(trust.root().tls_spki_pins(), &["bb".to_string()]);
    }

    #[test]
    fn policy_file_allowlist() {
        let p = PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![Action::FetchFile],
            allowed_services: vec![],
            allowed_files: vec!["/etc/os-release".into(), "/var/log/*".into()],
            allowed_patch_scopes: vec![],
            allowed_packages: vec![],
        };
        assert!(p.file_allowed("/etc/os-release"));
        assert!(p.file_allowed("/var/log/syslog"));
        assert!(p.file_allowed("/var/log/nested/x.log"));
        assert!(!p.file_allowed("/etc/shadow"));
        assert!(!p.file_allowed("/var/log/../etc/shadow"));
        assert!(!p.file_allowed("relative/path"));
    }

    #[test]
    fn rejects_metadata_missing_mldsa_signature() {
        let k = hybrid();
        let signed = root_for(&[&k], 1, 1);
        // Strip ML-DSA sigs
        let mut stripped = signed.clone();
        stripped
            .signatures
            .retain(|s| s.alg != SigAlgorithm::MlDsa65);
        assert!(Trust::new(&stripped, 1_700_000_000).is_err());
    }
}
