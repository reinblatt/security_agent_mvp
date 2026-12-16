//! `keyctl`: offline root ceremony, metadata signing, and lab bootstrap
//! (REBUILD_SPEC §6.3, §18).
//!
//! The lab uses this tool to generate all keys and signed metadata into a
//! git-ignored volume (`make lab-up` -> `keyctl lab-init`). No secret is compiled
//! into any release binary (§17 lesson 1).

use crypto::{FileKeyStore, HybridPublicKey, HybridSecretKey, KeyStore};
use proto::Action;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;
use trust::{
    Approver, ApproverSet, PolicyBundle, RoleKey, RoleKeys, RootMetadata, SignedMetadata,
    ROLE_APPROVER_SET, ROLE_AUDIT_CHECKPOINT, ROLE_JOB_SIGNER, ROLE_MODULE_SIGNER, ROLE_POLICY,
    ROLE_ROOT, ROLE_TLS_CA,
};

#[derive(Debug, Error)]
pub enum KeyctlError {
    #[error("io: {0}")]
    Io(String),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("serialize: {0}")]
    Serde(String),
    #[error("trust: {0}")]
    Trust(String),
}

impl From<std::io::Error> for KeyctlError {
    fn from(e: std::io::Error) -> Self {
        KeyctlError::Io(e.to_string())
    }
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), KeyctlError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        set_dir_mode(parent)?;
    }
    let data = serde_json::to_vec_pretty(value).map_err(|e| KeyctlError::Serde(e.to_string()))?;
    write_private(path, &data)?;
    Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), KeyctlError> {
    use std::io::Write;
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut f = std::fs::File::create(path)?;
    f.write_all(data)?;
    Ok(())
}

fn set_dir_mode(path: &Path) -> Result<(), KeyctlError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = path;
    Ok(())
}

fn load_key(path: &Path) -> Result<HybridSecretKey, KeyctlError> {
    FileKeyStore::new(path)
        .load_or_create()
        .map_err(|e| KeyctlError::Crypto(e.to_string()))
}

/// Layout of files produced by [`lab_init`].
pub struct LabLayout {
    pub root: PathBuf,
    pub policy: PathBuf,
    pub approvers: PathBuf,
    pub keys_dir: PathBuf,
    pub approver_seed: PathBuf,
}

/// Generate a full lab PKI/trust state into `dir`.
///
/// Root is 2-of-3 hybrid; a separate hybrid key is created per online role, plus
/// a simulated WebAuthn approver (EdDSA/Ed25519) for the lab.
pub fn lab_init(dir: &Path) -> Result<LabLayout, KeyctlError> {
    let keys_dir = dir.join("keys");
    std::fs::create_dir_all(&keys_dir)?;
    set_dir_mode(&keys_dir)?;

    let root_keys: Vec<HybridSecretKey> = (0..3)
        .map(|i| load_key(&keys_dir.join(format!("root-{i}.json"))))
        .collect::<Result<_, _>>()?;
    let job_signer = load_key(&keys_dir.join("job-signer.json"))?;
    let approver_set_key = load_key(&keys_dir.join("approver-set.json"))?;
    let policy_key = load_key(&keys_dir.join("policy.json"))?;
    let audit_checkpoint = load_key(&keys_dir.join("audit-checkpoint.json"))?;
    let module_signer = load_key(&keys_dir.join("module-signer.json"))?;
    let tls_ca = load_key(&keys_dir.join("tls-ca.json"))?;

    // Simulated WebAuthn approver key (EdDSA for simplicity in the lab).
    let approver_secret = crypto::Ed25519SecretKey::generate();
    let approver_seed = keys_dir.join("approver-0.json");
    write_json(
        &approver_seed,
        &serde_json::json!({ "ed25519_seed": hex::encode(approver_secret.to_seed()) }),
    )?;
    let approver_public = approver_secret.public_key().to_bytes();

    let mut roles: BTreeMap<String, RoleKeys> = BTreeMap::new();
    roles.insert(
        ROLE_ROOT.to_string(),
        RoleKeys {
            threshold: 2,
            keys: root_keys
                .iter()
                .map(|k| RoleKey::from_hybrid(&k.public_key()))
                .collect(),
        },
    );
    for (role, key) in [
        (ROLE_JOB_SIGNER, &job_signer),
        (ROLE_APPROVER_SET, &approver_set_key),
        (ROLE_POLICY, &policy_key),
        (ROLE_AUDIT_CHECKPOINT, &audit_checkpoint),
        (ROLE_MODULE_SIGNER, &module_signer),
        (ROLE_TLS_CA, &tls_ca),
    ] {
        roles.insert(role.to_string(), RoleKeys::single_hybrid(&key.public_key()));
    }

    let root = RootMetadata {
        version: 1,
        expires_at: 4_102_444_800, // 2100-01-01
        roles,
        tls_spki_pins: Vec::new(),
    };
    let signed_root = SignedMetadata::sign(&root, ROLE_ROOT, &root_keys)
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let root_path = dir.join("root.json");
    write_json(&root_path, &signed_root)?;

    // Policy bundle.
    let policy = PolicyBundle {
        version: 1,
        tenant_id: "tenant-a".into(),
        env: "prod".into(),
        allowed_actions: vec![
            Action::DiagnoseHost,
            Action::FetchFile,
            Action::Inventory,
            Action::VulnAssess,
            Action::PatchHost,
            Action::ApplyPatch,
            Action::RollbackPatch,
            Action::RestartService,
            Action::DeployUpatch,
        ],
        allowed_services: vec!["nginx".into(), "sshd".into()],
        allowed_files: vec!["/etc/os-release".into(), "/var/log/*".into()],
        allowed_patch_scopes: vec![proto::PatchScope::Security, proto::PatchScope::All],
        allowed_packages: Vec::new(),
    };
    let signed_policy = SignedMetadata::sign(&policy, ROLE_POLICY, &[policy_key])
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let policy_path = dir.join("policy.signed.json");
    write_json(&policy_path, &signed_policy)?;

    // Approver set with the simulated approver allowed to approve mutations.
    let approvers = ApproverSet {
        version: 1,
        tenant_id: "tenant-a".into(),
        approvers: vec![Approver {
            approver_id: "alice".into(),
            key_id: crypto::key_id(&approver_public),
            alg: "eddsa".into(),
            public_key: proto::b64_encode(&approver_public),
            actions: vec![
                Action::PatchHost,
                Action::ApplyPatch,
                Action::RollbackPatch,
                Action::RestartService,
                Action::DeployUpatch,
            ],
            envs: vec!["*".into()],
            role: "admin".into(),
        }],
        env_thresholds: BTreeMap::from([("prod".to_string(), 1u32)]),
        rp_id: "localhost".into(),
        origin: "http://localhost:8080".into(),
    };
    let signed_approvers = SignedMetadata::sign(&approvers, ROLE_APPROVER_SET, &[approver_set_key])
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let approvers_path = dir.join("approvers.signed.json");
    write_json(&approvers_path, &signed_approvers)?;

    Ok(LabLayout {
        root: root_path,
        policy: policy_path,
        approvers: approvers_path,
        keys_dir,
        approver_seed,
    })
}

/// Sign an arbitrary JSON payload as `role` with a hybrid key file.
pub fn sign_metadata(
    key_path: &Path,
    role: &str,
    input: &Path,
    output: &Path,
) -> Result<(), KeyctlError> {
    let key = load_key(key_path)?;
    let payload: serde_json::Value = serde_json::from_slice(&std::fs::read(input)?)
        .map_err(|e| KeyctlError::Serde(e.to_string()))?;
    let signed = SignedMetadata::sign(&payload, role, &[key])
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    write_json(output, &signed)
}

pub fn public_json(public: &HybridPublicKey) -> serde_json::Value {
    serde_json::json!({
        "ed25519": proto::b64_encode(&public.ed25519.to_bytes()),
        "ml_dsa": proto::b64_encode(&public.ml_dsa.to_bytes()),
        "ed25519_key_id": public.ed25519.key_id(),
        "ml_dsa_key_id": public.ml_dsa.key_id(),
    })
}
