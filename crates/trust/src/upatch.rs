//! Signed upatch manifests (§10, Phase 8).
//!
//! Manifests are signed by the `module-signer` role. The agent verifies the
//! signature via `Trust` before applying any upatch.

use crate::{SignedMetadata, Trust, TrustError, ROLE_MODULE_SIGNER};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpatchManifest {
    pub manifest_version: u32,
    pub cve_id: String,
    pub packages: Vec<String>,
    pub artifact_sha256: String,
    pub artifact_len: u64,
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

impl UpatchManifest {
    pub fn validate(&self) -> Result<(), TrustError> {
        if self.manifest_version != 1 {
            return Err(TrustError::Malformed("unsupported manifest_version".into()));
        }
        if self.cve_id.is_empty() {
            return Err(TrustError::Malformed("cve_id required".into()));
        }
        if self.packages.is_empty() {
            return Err(TrustError::Malformed("packages required".into()));
        }
        if hex::decode(&self.artifact_sha256)
            .map(|b| b.len() != 32)
            .unwrap_or(true)
        {
            return Err(TrustError::Malformed("invalid artifact_sha256".into()));
        }
        if self.artifact_len == 0 {
            return Err(TrustError::Malformed("artifact_len must be > 0".into()));
        }
        Ok(())
    }

    pub fn sign(&self, keys: &[crypto::HybridSecretKey]) -> Result<SignedMetadata, TrustError> {
        SignedMetadata::sign(self, ROLE_MODULE_SIGNER, keys)
    }
}

pub fn verify_upatch_manifest(
    trust: &Trust,
    signed: &SignedMetadata,
) -> Result<UpatchManifest, TrustError> {
    let _ = trust.verify_role_metadata(ROLE_MODULE_SIGNER, signed)?;
    let manifest: UpatchManifest = signed.parse()?;
    manifest.validate()?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RoleKeys, RootMetadata, SignedMetadata, Trust, ROLE_ROOT};
    use std::collections::BTreeMap;

    fn setup() -> (Trust, crypto::HybridSecretKey) {
        let root_key = crypto::HybridSecretKey::generate();
        let module_key = crypto::HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&root_key.public_key()),
        );
        roles.insert(
            ROLE_MODULE_SIGNER.to_string(),
            RoleKeys::single_hybrid(&module_key.public_key()),
        );
        let root = RootMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            roles,
            tls_spki_pins: vec![],
        };
        let signed_root = SignedMetadata::sign(&root, ROLE_ROOT, &[root_key]).unwrap();
        let trust = Trust::new(&signed_root, 1_700_000_000).unwrap();
        (trust, module_key)
    }

    #[test]
    fn verify_signed_manifest_ok() {
        let (trust, module_key) = setup();
        let m = UpatchManifest {
            manifest_version: 1,
            cve_id: "CVE-2024-0001".into(),
            packages: vec!["openssl".into()],
            artifact_sha256: "aa".repeat(32),
            artifact_len: 1234,
            target_version: None,
            notes: None,
        };
        let signed = m.sign(std::slice::from_ref(&module_key)).unwrap();
        let got = verify_upatch_manifest(&trust, &signed).unwrap();
        assert_eq!(got.cve_id, "CVE-2024-0001");
    }

    #[test]
    fn reject_unsigned_or_bad_manifest() {
        let (trust, _module_key) = setup();
        let bad = UpatchManifest {
            manifest_version: 2,
            cve_id: "CVE-2024-0001".into(),
            packages: vec!["openssl".into()],
            artifact_sha256: "aa".repeat(32),
            artifact_len: 1234,
            target_version: None,
            notes: None,
        };
        // sign with wrong key? easier: sign then tamper
        let signed = bad.sign(&[crypto::HybridSecretKey::generate()]).unwrap();
        assert!(verify_upatch_manifest(&trust, &signed).is_err());
    }
}
