//! Audit-checkpoint signing service (§13): the only component that holds
//! the `audit-checkpoint` role key. Ingest computes per-tenant audit-chain
//! commitments (last verified seq + Merkle root over agent head hashes) and
//! delegates signing here over mTLS; this service re-publishes the signed
//! checkpoint into an append-only directory served by the artifact mirror.
//!
//! The service never trusts caller-supplied signatures or key material — it
//! only signs the canonical `AuditCheckpoint` payload it is handed, under
//! its own key, and only for peers whose SPIFFE SAN is configured.

use crypto::KeyStore;
use std::path::{Path, PathBuf};
use trust::{AuditCheckpoint, SignedCheckpoint};

pub mod server;

#[derive(Debug, thiserror::Error)]
pub enum CkptError {
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("trust: {0}")]
    Trust(#[from] trust::TrustError),
    #[error("crypto: {0}")]
    Crypto(#[from] crypto::CryptoError),
}

/// Tenant ids become directory names — restrict to a safe alphabet so a
/// caller can never escape the publish root.
fn valid_tenant(tenant_id: &str) -> bool {
    !tenant_id.is_empty()
        && tenant_id.len() <= 128
        && tenant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub struct CheckpointService {
    key: crypto::HybridSecretKey,
    /// SPIFFE URI SANs permitted to call `/checkpoint` (the ingest service
    /// identity). Empty means signing is disabled — fail closed.
    client_sans: Vec<String>,
    /// Append-only publish root; checkpoints land at
    /// `{publish_dir}/{tenant_id}/{version}.json`.
    publish_dir: PathBuf,
}

impl CheckpointService {
    pub fn new(
        key_path: &Path,
        client_sans: Vec<String>,
        publish_dir: impl Into<PathBuf>,
    ) -> Result<Self, CkptError> {
        let key = crypto::FileKeyStore::new(key_path).load_or_create()?;
        Ok(Self {
            key,
            client_sans,
            publish_dir: publish_dir.into(),
        })
    }

    /// Test/fixture constructor with an in-memory key.
    #[cfg(test)]
    pub fn with_key(
        key: crypto::HybridSecretKey,
        client_sans: Vec<String>,
        publish_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            key,
            client_sans,
            publish_dir: publish_dir.into(),
        }
    }

    /// Whether `peer_san` (a verified client-cert SPIFFE URI) may sign.
    pub fn client_authorized(&self, peer_san: Option<&str>) -> bool {
        peer_san.is_some_and(|s| self.client_sans.iter().any(|c| c == s))
    }

    /// Sign `checkpoint` under the audit-checkpoint role and append it to the
    /// publish store. Versions are append-only per tenant: re-publishing an
    /// existing version is a conflict, never an overwrite — the store is the
    /// tamper-evidence anchor, so history must be immutable.
    pub fn publish(
        &self,
        checkpoint: &AuditCheckpoint,
    ) -> Result<SignedCheckpoint, CkptError> {
        if !valid_tenant(&checkpoint.tenant_id) {
            return Err(CkptError::BadRequest("invalid tenant_id"));
        }
        if checkpoint.version == 0 {
            return Err(CkptError::BadRequest("version must be > 0"));
        }
        if checkpoint.last_seq_per_agent.len() > 10_000 {
            return Err(CkptError::BadRequest("too many agents"));
        }
        let signed = checkpoint.sign(std::slice::from_ref(&self.key))?;

        let dir = self.publish_dir.join(&checkpoint.tenant_id);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.json", checkpoint.version));
        let bytes = serde_json::to_vec_pretty(&signed).map_err(std::io::Error::other)?;
        // create_new = atomic no-clobber: an existing version is a conflict.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(&bytes)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CkptError::Conflict("checkpoint version exists"));
            }
            Err(e) => return Err(e.into()),
        }
        Ok(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn cp(tenant: &str, version: u64) -> AuditCheckpoint {
        AuditCheckpoint::new(tenant, version, 1_700_000_000, BTreeMap::new(), &[])
    }

    #[test]
    fn signs_and_publishes_append_only() {
        let dir = tempfile::tempdir().unwrap();
        let svc = CheckpointService::with_key(
            crypto::HybridSecretKey::generate(),
            vec!["spiffe://x/service/ingest".into()],
            dir.path(),
        );
        assert!(svc.client_authorized(Some("spiffe://x/service/ingest")));
        assert!(!svc.client_authorized(Some("spiffe://x/tenant/t/agent/A1")));
        assert!(!svc.client_authorized(None));

        let signed = svc.publish(&cp("tenant-a", 1)).unwrap();
        assert!(dir.path().join("tenant-a/1.json").exists());
        assert_eq!(signed.signatures.len(), 2); // hybrid: Ed25519 + ML-DSA

        // Re-publishing the same version conflicts — never overwrites.
        assert!(matches!(
            svc.publish(&cp("tenant-a", 1)),
            Err(CkptError::Conflict(_))
        ));
        // Next version is fine.
        svc.publish(&cp("tenant-a", 2)).unwrap();
        // Path traversal / bad tenant rejected before touching disk.
        assert!(matches!(
            svc.publish(&cp("../escape", 3)),
            Err(CkptError::BadRequest(_))
        ));
        assert!(!dir.path().join("escape").exists());
    }
}
