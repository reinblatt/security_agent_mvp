//! `deploy_upatch` (§10, Phase 8).
//!
//! Manifests must be signed by the `module-signer` role. This module verifies
//! the manifest via `trust`, enforces policy (action + packages), then runs a
//! stub executor (no real Shirudo calls).

use crate::ActionError;
use proto::DeployUpatchParams;
use serde::Serialize;
use trust::{verify_upatch_manifest, PolicyBundle, SignedMetadata, Trust, UpatchManifest};

#[derive(Clone, Debug, Serialize)]
pub struct UpatchReport {
    pub cve_id: String,
    pub packages: Vec<String>,
    pub artifact_sha256: String,
    pub artifact_len: u64,
    pub applied: bool,
    pub stub: bool,
}

pub fn deploy_upatch(
    trust: &Trust,
    policy: &PolicyBundle,
    params: &DeployUpatchParams,
) -> Result<(UpatchManifest, UpatchReport), ActionError> {
    if !policy.action_allowed(proto::Action::DeployUpatch) {
        return Err(ActionError::ServiceDenied(
            "deploy_upatch not allowed".into(),
        ));
    }
    let signed_bytes = proto::b64_decode(&params.manifest).map_err(|e| ActionError::Command {
        program: "upatch".into(),
        message: format!("bad manifest base64: {e}"),
    })?;
    let signed: SignedMetadata =
        serde_json::from_slice(&signed_bytes).map_err(|e| ActionError::Command {
            program: "upatch".into(),
            message: format!("bad manifest json: {e}"),
        })?;
    let manifest = verify_upatch_manifest(trust, &signed).map_err(|e| ActionError::Command {
        program: "upatch".into(),
        message: format!("manifest verify failed: {e}"),
    })?;

    // Enforce allowed packages if policy restricts them.
    if !policy.allowed_packages.is_empty() {
        for pkg in &manifest.packages {
            if !policy.allowed_packages.iter().any(|p| p == pkg) {
                return Err(ActionError::Command {
                    program: "upatch".into(),
                    message: format!("package not allowed by policy: {pkg}"),
                });
            }
        }
    }

    // Stub executor: do not call Shirudo; just report.
    let report = UpatchReport {
        cve_id: manifest.cve_id.clone(),
        packages: manifest.packages.clone(),
        artifact_sha256: manifest.artifact_sha256.clone(),
        artifact_len: manifest.artifact_len,
        applied: true,
        stub: true,
    };
    Ok((manifest, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use trust::{
        PolicyBundle, RoleKeys, RootMetadata, SignedMetadata, Trust, UpatchManifest,
        ROLE_MODULE_SIGNER, ROLE_ROOT,
    };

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
    fn deploy_upatch_verifies_and_stubs() {
        let (trust, module_key) = setup();
        let manifest = UpatchManifest {
            manifest_version: 1,
            cve_id: "CVE-2024-0001".into(),
            packages: vec!["openssl".into()],
            artifact_sha256: "aa".repeat(32),
            artifact_len: 10,
            target_version: None,
            notes: None,
        };
        let signed = manifest.sign(std::slice::from_ref(&module_key)).unwrap();
        let signed_b64 = proto::b64_encode(&serde_json::to_vec(&signed).unwrap());
        let policy = PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![proto::Action::DeployUpatch],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![],
            allowed_packages: vec!["openssl".into()],
        };
        let params = proto::DeployUpatchParams {
            manifest: signed_b64,
        };
        let (m, report) = deploy_upatch(&trust, &policy, &params).unwrap();
        assert_eq!(m.cve_id, "CVE-2024-0001");
        assert!(report.applied && report.stub);
    }
}
