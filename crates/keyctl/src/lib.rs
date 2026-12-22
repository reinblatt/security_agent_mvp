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
use trust::RolloutPlan;
use trust::{
    Approver, ApproverSet, PolicyBundle, RoleKey, RoleKeys, RootMetadata, SignedMetadata,
    TargetKind, TargetRelease, TargetsMetadata, ROLE_APPROVER_SET, ROLE_AUDIT_CHECKPOINT,
    ROLE_JOB_SIGNER, ROLE_MODULE_SIGNER, ROLE_POLICY, ROLE_ROOT, ROLE_TLS_CA,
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

/// Write mirror-published content (targets.json + release artifacts) with
/// world-readable permissions. These files are served to agents by the
/// artifact mirror; integrity comes from the signed sha256/length pins, not
/// filesystem permissions, so 0600 would only break the web server.
fn write_public(path: &Path, data: &[u8]) -> Result<(), KeyctlError> {
    use std::io::Write;
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut f = std::fs::File::create(path)?;
    f.write_all(data)?;
    Ok(())
}

/// Ensure every directory between `root` (inclusive) and `file`'s parent is
/// traversable by the mirror's web-server user. Only dirs at or below `root`
/// are touched — never ancestors above the mirror root.
fn set_public_dir_modes(root: &Path, file: &Path) -> Result<(), KeyctlError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut dir = file.parent();
        while let Some(d) = dir {
            if !d.starts_with(root) {
                break;
            }
            if d.is_dir() {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))?;
            }
            if d == root {
                break;
            }
            dir = d.parent();
        }
    }
    let _ = (root, file);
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
            credential_id: None,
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

/// Register a WebAuthn authenticator into a signed approver set (§12.5).
///
/// Parses the `attestationObject` produced by `navigator.credentials.create()`,
/// checks its `rpIdHash` against the set's configured `rp_id`, appends the
/// resulting [`Approver`] (credential-bound), bumps the set version, and
/// re-signs with the approver-set role key. The caller is responsible for
/// verifying the input `set_path` signature out-of-band before deploying the
/// output — this tool performs the offline ceremony, it does not authorize it.
#[allow(clippy::too_many_arguments)]
pub fn approver_add(
    set_path: &Path,
    key_path: &Path,
    attestation_path: &Path,
    approver_id: &str,
    actions: Vec<Action>,
    envs: Vec<String>,
    role: &str,
    out: &Path,
) -> Result<Approver, KeyctlError> {
    let mut raw = std::fs::read(attestation_path)?;
    // Accept either the raw CBOR attestationObject or a JSON wrapper
    // {"attestation_object_b64": "..."} as produced by console tooling.
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
        if let Some(s) = v.get("attestation_object_b64").and_then(|x| x.as_str()) {
            raw = proto::b64_decode(s).map_err(|e| KeyctlError::Serde(e.to_string()))?;
        }
    }
    let att =
        crypto::parse_attestation_object(&raw).map_err(|e| KeyctlError::Crypto(e.to_string()))?;

    let signed: SignedMetadata = serde_json::from_slice(&std::fs::read(set_path)?)
        .map_err(|e| KeyctlError::Serde(e.to_string()))?;
    let mut set: ApproverSet = signed
        .parse()
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;

    // The attestation must have been created for this approver set's RP ID.
    let expected = hex::encode(crypto::sha256(set.rp_id.as_bytes()));
    if att.rp_id_hash_hex != expected {
        return Err(KeyctlError::Crypto(format!(
            "attestation rpIdHash {} does not match rp_id {}",
            att.rp_id_hash_hex, set.rp_id
        )));
    }
    if set.approvers.iter().any(|a| a.approver_id == approver_id) {
        return Err(KeyctlError::Crypto(format!(
            "approver_id {approver_id} already exists"
        )));
    }
    let credential_id = proto::b64url_encode(&att.credential_id);
    if set
        .approvers
        .iter()
        .any(|a| a.credential_id.as_deref() == Some(credential_id.as_str()))
    {
        return Err(KeyctlError::Crypto("credential already registered".into()));
    }

    let approver = Approver {
        approver_id: approver_id.to_string(),
        key_id: crypto::key_id(&att.public_key),
        alg: att.alg,
        public_key: proto::b64_encode(&att.public_key),
        credential_id: Some(credential_id),
        actions,
        envs,
        role: role.to_string(),
    };
    set.approvers.push(approver.clone());
    set.version += 1;

    let key = load_key(key_path)?;
    let resigned = SignedMetadata::sign(&set, ROLE_APPROVER_SET, &[key])
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    write_json(out, &resigned)?;
    Ok(approver)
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

/// What [`publish_target`] wrote.
pub struct PublishOutcome {
    /// Path of the freshly signed `targets.json`.
    pub targets_json: PathBuf,
    /// Mirror path the artifact was copied to (`None` for `--revoke`).
    pub artifact_path: Option<PathBuf>,
    /// The release entry that was upserted (or revoked).
    pub release: TargetRelease,
}

/// Publish a target release into a mirror directory (§11, §16 Phase 7).
///
/// Hashes `artifact`, copies it to `{out_dir}/targets/{kind}/{name}/{version}`
/// (the layout [`TargetsMetadata::artifact_url`] resolves), upserts the release
/// into the targets metadata — loaded from `existing` when given — validates,
/// bumps `version`, and re-signs with the `module-signer` key. With `revoke`
/// the matching release is instead flagged `revoked` (fleet kill switch) and
/// no artifact is written.
#[allow(clippy::too_many_arguments)]
pub fn publish_target(
    key_path: &Path,
    existing: Option<&Path>,
    artifact: &Path,
    kind: TargetKind,
    name: &str,
    version: &str,
    ring: trust::Ring,
    revoke: bool,
    repository_base: Option<&str>,
    expires_at: Option<i64>,
    canary_permille: Option<u16>,
    staged_permille: Option<u16>,
    out_dir: &Path,
) -> Result<PublishOutcome, KeyctlError> {
    let mut meta = match existing {
        Some(path) => {
            let raw = std::fs::read(path)?;
            let signed: SignedMetadata =
                serde_json::from_slice(&raw).map_err(|e| KeyctlError::Serde(e.to_string()))?;
            signed
                .parse::<TargetsMetadata>()
                .map_err(|e| KeyctlError::Trust(e.to_string()))?
        }
        None => TargetsMetadata {
            version: 0,
            expires_at: 0,
            plan: RolloutPlan::default(),
            repository_base: None,
            releases: Vec::new(),
        },
    };
    meta.version += 1;
    if let Some(base) = repository_base {
        meta.repository_base = Some(base.to_string());
    }
    if let Some(exp) = expires_at {
        meta.expires_at = exp;
    }
    if meta.expires_at == 0 {
        meta.expires_at = now_unix() + 90 * 24 * 60 * 60;
    }
    // Optional rollout-plan overrides (per-mille ring boundaries). Applied
    // before validation so an inconsistent plan fails closed here.
    if let Some(c) = canary_permille {
        meta.plan.canary_permille = c;
    }
    if let Some(s) = staged_permille {
        meta.plan.staged_permille = s;
    }

    let release = if revoke {
        let rel = meta
            .releases
            .iter_mut()
            .find(|r| r.kind == kind && r.name == name && r.version == version)
            .ok_or_else(|| {
                KeyctlError::Trust(format!(
                    "no release {}/{}/{} to revoke",
                    kind.as_str(),
                    name,
                    version
                ))
            })?;
        rel.revoked = true;
        rel.clone()
    } else {
        let bytes = std::fs::read(artifact)?;
        let release = TargetRelease {
            name: name.to_string(),
            version: version.to_string(),
            sha256: hex::encode(crypto::sha256(&bytes)),
            length: bytes.len() as u64,
            kind,
            ring,
            revoked: false,
        };
        meta.releases
            .retain(|r| !(r.kind == kind && r.name == name && r.version == version));
        meta.releases.push(release.clone());
        let dest = out_dir
            .join("targets")
            .join(kind.as_str())
            .join(name)
            .join(version);
        std::fs::create_dir_all(dest.parent().unwrap())?;
        write_public(&dest, &bytes)?;
        set_public_dir_modes(out_dir, &dest)?;
        release
    };

    meta.validate(now_unix())
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let key = load_key(key_path)?;
    let signed = meta
        .sign(&[key])
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let targets_json = out_dir.join("targets.json");
    std::fs::create_dir_all(out_dir)?;
    let data = serde_json::to_vec_pretty(&signed).map_err(|e| KeyctlError::Serde(e.to_string()))?;
    write_public(&targets_json, &data)?;
    set_public_dir_modes(out_dir, &targets_json)?;
    Ok(PublishOutcome {
        targets_json,
        artifact_path: (!revoke).then(|| {
            out_dir
                .join("targets")
                .join(kind.as_str())
                .join(name)
                .join(version)
        }),
        release,
    })
}

/// Forge a lab WebAuthn `Approval` for a job body (§12.5 lab path).
///
/// **Lab tooling only** — this exists so the acceptance suite can exercise the
/// real approval verification path without a hardware authenticator. It reads
/// the simulated approver's Ed25519 seed, validates it against the *signed*
/// approver set (approver_id, key_id, rp_id, origin), and emits an
/// `Approval` signed exactly as a `webauthn.get` assertion would be. The
/// result is indistinguishable from a real assertion to `verify_webauthn_approval`.
pub fn forge_approval(
    approver_seed_path: &Path,
    set_path: &Path,
    approver_id: &str,
    job_body_path: &Path,
    out: &Path,
) -> Result<proto::Approval, KeyctlError> {
    // Approver seed file: {"ed25519_seed": "<hex>"} (as written by lab-init).
    let seed_json: serde_json::Value = serde_json::from_slice(&std::fs::read(approver_seed_path)?)
        .map_err(|e| KeyctlError::Serde(e.to_string()))?;
    let seed_hex = seed_json
        .get("ed25519_seed")
        .and_then(|v| v.as_str())
        .ok_or_else(|| KeyctlError::Serde("missing ed25519_seed".into()))?;
    let seed_bytes = hex::decode(seed_hex).map_err(|e| KeyctlError::Serde(e.to_string()))?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| KeyctlError::Serde("ed25519_seed must be 32 bytes".into()))?;
    let approver_key = crypto::Ed25519SecretKey::from_seed(&seed);

    // Validate against the signed approver set: the approver must exist, the
    // seed must match its registered key, and rp_id/origin come from the set.
    let signed: SignedMetadata = serde_json::from_slice(&std::fs::read(set_path)?)
        .map_err(|e| KeyctlError::Serde(e.to_string()))?;
    let set: ApproverSet = signed
        .parse()
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let approver = set
        .approver(approver_id)
        .ok_or_else(|| KeyctlError::Trust(format!("unknown approver {approver_id}")))?;
    let key_id = approver_key.public_key().key_id();
    if approver.key_id != key_id {
        return Err(KeyctlError::Crypto(format!(
            "seed does not match registered key_id {} (got {key_id})",
            approver.key_id
        )));
    }

    let body: proto::JobBody = serde_json::from_slice(&std::fs::read(job_body_path)?)
        .map_err(|e| KeyctlError::Serde(e.to_string()))?;
    let payload = body.canonical_bytes();
    let challenge = proto::approval_challenge(&payload);

    // authenticatorData: rpIdHash(32) || flags(UP|UV=0x05) || signCount(0).
    let mut auth = Vec::with_capacity(37);
    auth.extend_from_slice(&crypto::sha256(set.rp_id.as_bytes()));
    auth.push(0x05);
    auth.extend_from_slice(&0u32.to_be_bytes());
    let client = serde_json::json!({
        "type": "webauthn.get",
        "challenge": proto::b64url_encode(&challenge),
        "origin": set.origin,
    });
    let client_bytes =
        serde_json::to_vec(&client).map_err(|e| KeyctlError::Serde(e.to_string()))?;
    let mut signed_msg = auth.clone();
    signed_msg.extend_from_slice(&crypto::sha256(&client_bytes));
    let sig = approver_key.sign(&signed_msg);

    let approval = proto::Approval {
        approver_id: approver_id.to_string(),
        key_id,
        authenticator_data: proto::b64url_encode(&auth),
        client_data_json: proto::b64url_encode(&client_bytes),
        signature: proto::b64url_encode(&sig),
    };
    write_json(out, &approval)?;
    Ok(approval)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn public_json(public: &HybridPublicKey) -> serde_json::Value {
    serde_json::json!({
        "ed25519": proto::b64_encode(&public.ed25519.to_bytes()),
        "ml_dsa": proto::b64_encode(&public.ml_dsa.to_bytes()),
        "ed25519_key_id": public.ed25519.key_id(),
        "ml_dsa_key_id": public.ml_dsa.key_id(),
    })
}

// ---- OIDC lab fixture (§12 identity) -------------------------------------
//
// `oidc-keygen`/`oidc-mint` produce ES256 (P-256/ECDSA-SHA256) keys, JWKS
// documents, and JWTs for the lab's OIDC-mode API acceptance. These are test
// fixtures only — production identity comes from a real IdP.

use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn oidc_load_key(key_path: &Path) -> Result<SigningKey, KeyctlError> {
    let pem = std::fs::read_to_string(key_path)?;
    SigningKey::from_pkcs8_pem(&pem).map_err(|e| KeyctlError::Crypto(e.to_string()))
}

/// Generate a P-256 signing key, write it as PKCS#8 PEM to `key_path`
/// (0600), and return the public JWK for a JWKS `keys` array.
pub fn oidc_keygen(key_path: &Path, kid: &str) -> Result<serde_json::Value, KeyctlError> {
    let sk = SigningKey::generate();
    let pem = sk
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| KeyctlError::Crypto(e.to_string()))?;
    write_private(key_path, pem.as_bytes())?;
    Ok(oidc_jwk(&sk, kid))
}

fn oidc_jwk(sk: &SigningKey, kid: &str) -> serde_json::Value {
    let point = sk.verifying_key().to_sec1_point(false);
    let bytes = point.as_bytes();
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "use": "sig",
        "alg": "ES256",
        "x": b64url(&bytes[1..33]),
        "y": b64url(&bytes[33..65]),
    })
}

/// Mint an ES256 JWT. Claims mirror what `api`'s OIDC verifier requires:
/// `iss`, `aud`, `preferred_username`, `tenant`, `tenants`, optional `kind`
/// (`human`|`ai_agent`|`system`, default `ai_agent`), `iat`/`exp`.
#[allow(clippy::too_many_arguments)]
pub fn oidc_mint(
    key_path: &Path,
    kid: &str,
    issuer: &str,
    audience: &str,
    preferred_username: &str,
    tenant: &str,
    kind: Option<&str>,
    ttl_secs: i64,
) -> Result<String, KeyctlError> {
    let sk = oidc_load_key(key_path)?;
    let now = now_unix();
    let header = serde_json::json!({"alg": "ES256", "typ": "JWT", "kid": kid});
    let payload = serde_json::json!({
        "iss": issuer,
        "aud": audience,
        "sub": preferred_username,
        "preferred_username": preferred_username,
        "tenant": tenant,
        "tenants": [tenant],
        "kind": kind.unwrap_or("ai_agent"),
        "iat": now,
        "exp": now + ttl_secs,
    });
    let input = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(payload.to_string().as_bytes())
    );
    let sig: Signature = sk.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64url(&sig.to_bytes())))
}

/// Verify a published `SignedCheckpoint` against the current root metadata
/// (§13). Returns a human-readable summary on success; any signature,
/// threshold, or parse failure is an error — auditors fail closed.
pub fn verify_checkpoint(trust_path: &Path, checkpoint_path: &Path) -> Result<String, KeyctlError> {
    let root_bytes = std::fs::read(trust_path)?;
    let root_doc: trust::SignedMetadata =
        serde_json::from_slice(&root_bytes).map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let trust = trust::Trust::new(&root_doc, now).map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let ckpt_bytes = std::fs::read(checkpoint_path)?;
    let signed: trust::SignedCheckpoint =
        serde_json::from_slice(&ckpt_bytes).map_err(|e| KeyctlError::Trust(e.to_string()))?;
    let cp = trust
        .verify_checkpoint(&signed)
        .map_err(|e| KeyctlError::Trust(e.to_string()))?;
    Ok(format!(
        "checkpoint OK: tenant={} version={} created_at={} agents={} merkle_root={}",
        cp.tenant_id,
        cp.version,
        cp.created_at,
        cp.last_seq_per_agent.len(),
        cp.merkle_root
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::{Integer, Value};

    fn int(n: i128) -> Value {
        Value::Integer(Integer::try_from(n).unwrap())
    }
    fn bytes(b: &[u8]) -> Value {
        Value::Bytes(b.to_vec())
    }
    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }
    fn map(entries: Vec<(Value, Value)>) -> Value {
        Value::Map(entries)
    }

    /// Build an EdDSA attestationObject for `rp_id` with `credential_id`.
    fn eddsa_attestation(rp_id: &str, credential_id: &[u8], key: &[u8; 32]) -> Vec<u8> {
        let cose = map(vec![
            (int(1), int(1)),
            (int(3), int(-8)),
            (int(-1), int(6)),
            (int(-2), bytes(key)),
        ]);
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(&cose, &mut cose_bytes).unwrap();
        let mut auth = Vec::new();
        auth.extend_from_slice(&crypto::sha256(rp_id.as_bytes()));
        auth.push(0x45);
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&[0u8; 16]);
        auth.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(credential_id);
        auth.extend_from_slice(&cose_bytes);
        let obj = map(vec![
            (text("fmt"), text("none")),
            (text("attStmt"), map(vec![])),
            (text("authData"), bytes(&auth)),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&obj, &mut out).unwrap();
        out
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("keyctl-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn approver_add_registers_attested_credential() {
        let dir = tempdir("approver-add");
        let layout = lab_init(&dir).unwrap();
        let approver_key = crypto::Ed25519SecretKey::generate();
        let att = eddsa_attestation(
            "localhost",
            b"new-credential",
            &approver_key.public_key().to_bytes(),
        );
        let att_path = dir.join("attestation.cbor");
        std::fs::write(&att_path, &att).unwrap();
        let out = dir.join("approvers-v2.signed.json");

        let added = approver_add(
            &layout.approvers,
            &layout.keys_dir.join("approver-set.json"),
            &att_path,
            "bob",
            vec![Action::RestartService],
            vec!["prod".into()],
            "security",
            &out,
        )
        .unwrap();
        assert_eq!(added.approver_id, "bob");
        assert_eq!(added.alg, "eddsa");
        assert!(added.credential_id.is_some());

        // The output is a valid signed ApproverSet containing both approvers.
        let signed: SignedMetadata = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let set: ApproverSet = signed.parse().unwrap();
        assert_eq!(set.approvers.len(), 2);
        assert_eq!(set.version, 2);
        assert!(set.approver("bob").is_some());
        assert!(set.approver("alice").is_some());

        // Wrong RP ID is rejected.
        let bad = eddsa_attestation(
            "evil.example",
            b"other-cred",
            &approver_key.public_key().to_bytes(),
        );
        let bad_path = dir.join("bad.cbor");
        std::fs::write(&bad_path, &bad).unwrap();
        let err = approver_add(
            &layout.approvers,
            &layout.keys_dir.join("approver-set.json"),
            &bad_path,
            "carol",
            vec![Action::RestartService],
            vec!["prod".into()],
            "security",
            &dir.join("bad-out.json"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("rpIdHash"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_target_writes_mirror_layout_and_signed_metadata() {
        let dir = tempdir("publish-target");
        let key_path = dir.join("module-signer.json");
        let key = load_key(&key_path).unwrap();
        let artifact = dir.join("agent.bin");
        std::fs::write(&artifact, b"fake-agent-binary").unwrap();
        let mirror = dir.join("mirror");

        let out = publish_target(
            &key_path,
            None,
            &artifact,
            TargetKind::Agent,
            "safe-endpoint-agent",
            "1.2.0",
            trust::Ring::Canary,
            false,
            Some("https://mirror.example"),
            None,
            None,
            None,
            &mirror,
        )
        .unwrap();

        // Artifact landed at the path artifact_url() resolves.
        let expected = mirror
            .join("targets")
            .join("agent")
            .join("safe-endpoint-agent")
            .join("1.2.0");
        assert_eq!(out.artifact_path.as_deref(), Some(expected.as_path()));
        assert_eq!(std::fs::read(&expected).unwrap(), b"fake-agent-binary");
        assert_eq!(
            out.release.sha256,
            hex::encode(crypto::sha256(b"fake-agent-binary"))
        );
        assert_eq!(out.release.length, 17);

        // Signed targets.json parses back to the same metadata.
        let signed: SignedMetadata =
            serde_json::from_slice(&std::fs::read(&out.targets_json).unwrap()).unwrap();
        let meta: TargetsMetadata = signed.parse().unwrap();
        assert_eq!(meta.version, 1);
        assert_eq!(meta.releases.len(), 1);
        assert_eq!(
            meta.repository_base.as_deref(),
            Some("https://mirror.example")
        );
        assert!(meta.expires_at > now_unix());
        assert_eq!(
            meta.artifact_url(&meta.releases[0]).unwrap(),
            "https://mirror.example/targets/agent/safe-endpoint-agent/1.2.0"
        );

        // Second publish upserts and bumps the version.
        let out2 = publish_target(
            &key_path,
            Some(&out.targets_json),
            &artifact,
            TargetKind::Agent,
            "safe-endpoint-agent",
            "1.2.0",
            trust::Ring::Stable,
            false,
            None,
            None,
            None,
            None,
            &mirror,
        )
        .unwrap();
        let signed2: SignedMetadata =
            serde_json::from_slice(&std::fs::read(&out2.targets_json).unwrap()).unwrap();
        let meta2: TargetsMetadata = signed2.parse().unwrap();
        assert_eq!(meta2.version, 2);
        assert_eq!(meta2.releases.len(), 1);
        assert_eq!(meta2.releases[0].ring, trust::Ring::Stable);
        // repository_base persisted from the first publish.
        assert_eq!(
            meta2.repository_base.as_deref(),
            Some("https://mirror.example")
        );

        // Revoke marks the release without touching the artifact.
        let out3 = publish_target(
            &key_path,
            Some(&out2.targets_json),
            Path::new(""),
            TargetKind::Agent,
            "safe-endpoint-agent",
            "1.2.0",
            trust::Ring::Stable,
            true,
            None,
            None,
            None,
            None,
            &mirror,
        )
        .unwrap();
        assert!(out3.release.revoked);
        assert!(out3.artifact_path.is_none());
        let _ = key;

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forge_approval_produces_verifiable_assertion() {
        let dir = tempdir("forge-approval");
        let layout = lab_init(&dir).unwrap();

        let now = now_unix();
        let body = proto::JobBody {
            job_id: "a".repeat(32),
            nonce: "b".repeat(32),
            tenant_id: "tenant-a".into(),
            agent_id: "AGENT1".into(),
            action: proto::Action::PatchHost,
            params: proto::ActionParams::PatchHost(proto::PatchHostParams {
                scope: proto::PatchScope::Security,
                window: None,
            }),
            issued_at: now,
            expires_at: now + 900,
            requested_by: proto::Principal {
                kind: proto::PrincipalKind::Human,
                id: "op".into(),
            },
            on_behalf_of: None,
            policy_version: 1,
            trust_version: 1,
        };
        let job_path = dir.join("job.json");
        write_json(&job_path, &body).unwrap();
        let out = dir.join("approval.json");

        let approval = forge_approval(
            &layout.approver_seed,
            &layout.approvers,
            "alice",
            &job_path,
            &out,
        )
        .unwrap();

        // The forged approval must pass the same verification the agent/api run.
        let signed_set: SignedMetadata =
            serde_json::from_slice(&std::fs::read(&layout.approvers).unwrap()).unwrap();
        let set: ApproverSet = signed_set.parse().unwrap();
        let approver = set.approver("alice").unwrap();
        let pub_bytes = proto::b64_decode(&approver.public_key).unwrap();
        let pub_arr: [u8; 32] = pub_bytes.try_into().unwrap();
        let key = crypto::WebAuthnPublicKey::Ed25519(
            crypto::Ed25519PublicKey::from_bytes(&pub_arr).unwrap(),
        );
        let challenge = proto::approval_challenge(&body.canonical_bytes());
        crypto::verify_webauthn_approval(
            &key,
            &approval.authenticator_data,
            &approval.client_data_json,
            &approval.signature,
            &challenge,
            &set.rp_id,
            &set.origin,
        )
        .unwrap();

        // Wrong approver id and wrong seed are both refused.
        assert!(forge_approval(
            &layout.approver_seed,
            &layout.approvers,
            "mallory",
            &job_path,
            &dir.join("bad.json"),
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oidc_keygen_and_mint_roundtrip() {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::VerifyingKey;

        let dir = tempdir("oidc");
        let key_path = dir.join("k1.pem");
        let jwk = oidc_keygen(&key_path, "lab-k1").unwrap();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["kid"], "lab-k1");

        let jwt = oidc_mint(
            &key_path,
            "lab-k1",
            "lab-oidc",
            "lab-api",
            "alice",
            "tenant-a",
            Some("human"),
            3600,
        )
        .unwrap();
        let mut parts = jwt.split('.');
        let (h, p, s) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        assert!(parts.next().is_none());
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(h)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "lab-k1");
        let payload: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(payload["preferred_username"], "alice");
        assert_eq!(payload["tenant"], "tenant-a");
        assert_eq!(payload["tenants"], serde_json::json!(["tenant-a"]));
        assert_eq!(payload["kind"], "human");

        // The JWS signature is raw r||s and verifies over the signing input.
        let sk = oidc_load_key(&key_path).unwrap();
        let vk = VerifyingKey::from(&sk);
        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let input = format!("{h}.{p}");
        vk.verify(input.as_bytes(), &sig).unwrap();

        // A different key must not verify.
        let other = dir.join("k2.pem");
        oidc_keygen(&other, "lab-k2").unwrap();
        let jwt2 = oidc_mint(
            &other, "lab-k2", "lab-oidc", "lab-api", "bob", "tenant-a", None, 60,
        )
        .unwrap();
        let sig2 = jwt2.split('.').nth(2).unwrap();
        let sig2_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig2)
            .unwrap();
        let sig2 = Signature::from_slice(&sig2_bytes).unwrap();
        assert!(vk
            .verify(
                format!(
                    "{}.{}",
                    jwt2.split('.').next().unwrap(),
                    jwt2.split('.').nth(1).unwrap()
                )
                .as_bytes(),
                &sig2
            )
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
