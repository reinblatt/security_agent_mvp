//! Agent-side signed trust-material refresh (§6.3, §7.2).
//!
//! Agents bootstrap trust/policy/approver-set from on-disk files, but those
//! are static: removing an approver or rotating a signer key would require
//! touching every host. This module adds the live-update path:
//!
//! * `load_applied` picks, per document, the highest-version candidate that
//!   verifies — bootstrap files compete with previously-persisted applied
//!   docs under `{state_dir}/trust/`, so a restart never downgrades.
//! * `TrustRefresher::fetch` pulls the three signed docs from a configured
//!   URL (the artifact mirror in the lab; a control-plane endpoint in
//!   production — the URL is a bootstrap hint only, integrity comes from the
//!   signatures).
//!
//! Rollback protection is enforced by the verifier, not the transport:
//!
//! * root — [`Trust::accept_root_update`] requires a strictly higher
//!   version, a signature from a threshold of the *current* root role, and a
//!   self-consistent *new* root. Replays and downgrades are rejected.
//! * policy / approver set — verified under the current root, then adopted
//!   only when `version` is strictly greater than the applied version. An
//!   attacker replaying an old (still-validly-signed) document cannot roll
//!   the agent back; the operator must bump the version to publish.
//!
//! Applied docs are persisted so a restart resumes at the newest verified
//! material instead of the (possibly stale) bootstrap files.

use crate::fetch::ArtifactFetcher;
use std::io;
use std::path::{Path, PathBuf};
use trust::{ApproverSet, PolicyBundle, SignedMetadata, Trust};

/// The three signed trust documents, as wire `SignedMetadata`.
#[derive(Clone)]
pub struct TrustDocs {
    pub root: SignedMetadata,
    pub policy: SignedMetadata,
    pub approvers: SignedMetadata,
}

fn read_signed(path: &Path) -> io::Result<Option<SignedMetadata>> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Payload `version` of any trust doc — all three schemas carry one. This is
/// only a candidate-ordering hint; adoption still requires full verification.
fn doc_version(signed: &SignedMetadata) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct V {
        version: u64,
    }
    signed.parse::<V>().ok().map(|v| v.version)
}

/// Bootstrap + persisted candidates for the root doc; returns the
/// highest-version candidate that self-verifies at `now`.
fn select_root(
    candidates: Vec<SignedMetadata>,
    now: i64,
) -> Result<(Trust, SignedMetadata), String> {
    let mut best: Option<(u64, Trust, SignedMetadata)> = None;
    for doc in candidates {
        let Some(v) = doc_version(&doc) else {
            continue;
        };
        if best.as_ref().is_some_and(|(bv, _, _)| v <= *bv) {
            continue;
        }
        if let Ok(t) = Trust::new(&doc, now) {
            best = Some((v, t, doc));
        }
    }
    best.map(|(_, t, d)| (t, d))
        .ok_or_else(|| "no verifiable root metadata".to_string())
}

/// Highest-version candidate that verifies under `trust`, parsed via
/// `verify` (which also yields the typed bundle for its `.version`).
fn select_role<T>(
    trust: &Trust,
    candidates: Vec<SignedMetadata>,
    verify: impl Fn(&Trust, &SignedMetadata) -> Result<T, trust::TrustError>,
    version: impl Fn(&T) -> u64,
) -> Result<(T, SignedMetadata), String> {
    let mut best: Option<(u64, T, SignedMetadata)> = None;
    for doc in candidates {
        let Ok(bundle) = verify(trust, &doc) else {
            continue;
        };
        let v = version(&bundle);
        if best.as_ref().is_some_and(|(bv, _, _)| v <= *bv) {
            continue;
        }
        best = Some((v, bundle, doc));
    }
    best.map(|(_, b, d)| (b, d))
        .ok_or_else(|| "no verifiable role metadata".to_string())
}

fn candidates(primary: &Path, persisted: &Path) -> Vec<SignedMetadata> {
    [primary, persisted]
        .iter()
        .filter_map(|p| read_signed(p).ok().flatten())
        .collect()
}

/// Load the trust material the daemon should run with: for each document,
/// the highest-version candidate that verifies, chosen between the bootstrap
/// file (`primary`) and the last applied doc persisted under
/// `{state_dir}/trust/`. Fails closed when nothing verifies.
pub fn load_applied(
    trust_path: &Path,
    policy_path: &Path,
    approvers_path: &Path,
    trust_dir: &Path,
    now: i64,
) -> Result<(Trust, PolicyBundle, ApproverSet, TrustDocs), String> {
    let root_file = read_signed(trust_path).map_err(|e| e.to_string())?;
    let root_persisted = read_signed(&trust_dir.join("root.json")).map_err(|e| e.to_string())?;
    let mut roots = Vec::new();
    if let Some(d) = root_file {
        roots.push(d);
    }
    if let Some(d) = root_persisted {
        roots.push(d);
    }
    let (trust, root_doc) = select_root(roots, now)?;

    let policy = select_role(
        &trust,
        candidates(policy_path, &trust_dir.join("policy.signed.json")),
        |t, d| t.policy_bundle(d),
        |b| b.version,
    )?;
    let approvers = select_role(
        &trust,
        candidates(approvers_path, &trust_dir.join("approvers.signed.json")),
        |t, d| t.approver_set(d),
        |b| b.version,
    )?;

    Ok((
        trust,
        policy.0,
        approvers.0,
        TrustDocs {
            root: root_doc,
            policy: policy.1,
            approvers: approvers.1,
        },
    ))
}

/// Fetches the three signed trust docs from the configured base URL.
/// Transport is plaintext-tolerant: integrity is enforced by signatures.
pub struct TrustRefresher {
    fetcher: ArtifactFetcher,
    base: String,
    /// `{state_dir}/trust` — applied docs persisted here.
    pub dir: PathBuf,
}

impl TrustRefresher {
    pub fn new(state_dir: &Path, base: impl Into<String>) -> Self {
        Self {
            fetcher: ArtifactFetcher::default(),
            base: base.into().trim_end_matches('/').to_string(),
            dir: state_dir.join("trust"),
        }
    }

    /// GET `{base}/{name}` for each trust doc. Any transport/parse failure
    /// aborts the whole cycle — a partial refresh is never applied.
    pub async fn fetch(&self) -> Result<TrustDocs, String> {
        Ok(TrustDocs {
            root: self.get_doc("root.json").await?,
            policy: self.get_doc("policy.signed.json").await?,
            approvers: self.get_doc("approvers.signed.json").await?,
        })
    }

    async fn get_doc(&self, name: &str) -> Result<SignedMetadata, String> {
        let url = format!("{}/{name}", self.base);
        let bytes = self
            .fetcher
            .get_bytes(None, &url)
            .await
            .map_err(|e| format!("{name} fetch: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("{name} parse: {e}"))
    }

    /// Atomically persist an adopted doc (tmp + rename).
    pub fn persist_doc(&self, name: &str, doc: &SignedMetadata) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let bytes = serde_json::to_vec(doc).map_err(io::Error::other)?;
        let path = self.dir.join(name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, &bytes)?;
        std::fs::rename(&tmp, &path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::Action;
    use std::collections::BTreeMap;
    use trust::{
        ApproverSet, PolicyBundle, RoleKeys, RootMetadata, ROLE_APPROVER_SET, ROLE_POLICY,
        ROLE_ROOT,
    };

    const NOW: i64 = 1_700_000_000;

    struct Fixture {
        root_key: crypto::HybridSecretKey,
        policy_key: crypto::HybridSecretKey,
        approver_key: crypto::HybridSecretKey,
        root: SignedMetadata,
        policy_v1: SignedMetadata,
        approvers_v1: SignedMetadata,
    }

    fn fixture() -> Fixture {
        let root_key = crypto::HybridSecretKey::generate();
        let policy_key = crypto::HybridSecretKey::generate();
        let approver_key = crypto::HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&root_key.public_key()),
        );
        roles.insert(
            ROLE_POLICY.to_string(),
            RoleKeys::single_hybrid(&policy_key.public_key()),
        );
        roles.insert(
            ROLE_APPROVER_SET.to_string(),
            RoleKeys::single_hybrid(&approver_key.public_key()),
        );
        let root_meta = RootMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            roles,
            tls_spki_pins: vec![],
        };
        let root =
            SignedMetadata::sign(&root_meta, ROLE_ROOT, std::slice::from_ref(&root_key)).unwrap();
        let policy_v1 = SignedMetadata::sign(
            &PolicyBundle {
                version: 1,
                tenant_id: "tenant-a".into(),
                env: "prod".into(),
                allowed_actions: vec![Action::Inventory],
                allowed_services: vec![],
                allowed_files: vec![],
                allowed_patch_scopes: vec![],
                allowed_packages: vec![],
            },
            ROLE_POLICY,
            std::slice::from_ref(&policy_key),
        )
        .unwrap();
        let approvers_v1 = SignedMetadata::sign(
            &ApproverSet {
                version: 1,
                tenant_id: "tenant-a".into(),
                approvers: vec![],
                env_thresholds: BTreeMap::new(),
                rp_id: "lab".into(),
                origin: "https://console.lab".into(),
            },
            ROLE_APPROVER_SET,
            std::slice::from_ref(&approver_key),
        )
        .unwrap();
        Fixture {
            root_key,
            policy_key,
            approver_key,
            root,
            policy_v1,
            approvers_v1,
        }
    }

    fn write(path: &Path, doc: &SignedMetadata) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(doc).unwrap()).unwrap();
    }

    /// A policy doc at `version`, signed by `key` under `role`.
    fn policy_doc(version: u64, key: &crypto::HybridSecretKey) -> SignedMetadata {
        SignedMetadata::sign(
            &PolicyBundle {
                version,
                tenant_id: "tenant-a".into(),
                env: "prod".into(),
                allowed_actions: vec![Action::Inventory],
                allowed_services: vec![],
                allowed_files: vec![],
                allowed_patch_scopes: vec![],
                allowed_packages: vec![],
            },
            ROLE_POLICY,
            std::slice::from_ref(key),
        )
        .unwrap()
    }

    #[test]
    fn load_applied_prefers_persisted_newer_version() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        let boot = dir.path().join("boot");
        let trust_dir = dir.path().join("state/trust");
        write(&boot.join("root.json"), &f.root);
        write(&boot.join("policy.signed.json"), &f.policy_v1);
        write(&boot.join("approvers.signed.json"), &f.approvers_v1);
        // Simulate a prior refresh: persisted policy v2.
        let refresher = TrustRefresher::new(&dir.path().join("state"), "http://unused");
        refresher
            .persist_doc("policy.signed.json", &policy_doc(2, &f.policy_key))
            .unwrap();

        let (_, policy, _, _) = load_applied(
            &boot.join("root.json"),
            &boot.join("policy.signed.json"),
            &boot.join("approvers.signed.json"),
            &trust_dir,
            NOW,
        )
        .unwrap();
        assert_eq!(policy.version, 2);
    }

    #[test]
    fn load_applied_rejects_forged_persisted_doc() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        let boot = dir.path().join("boot");
        let trust_dir = dir.path().join("state/trust");
        write(&boot.join("root.json"), &f.root);
        write(&boot.join("policy.signed.json"), &f.policy_v1);
        write(&boot.join("approvers.signed.json"), &f.approvers_v1);
        // Persisted doc claims v99 but is signed by a foreign key.
        let evil = crypto::HybridSecretKey::generate();
        let refresher = TrustRefresher::new(&dir.path().join("state"), "http://unused");
        refresher
            .persist_doc("policy.signed.json", &policy_doc(99, &evil))
            .unwrap();

        let (_, policy, _, _) = load_applied(
            &boot.join("root.json"),
            &boot.join("policy.signed.json"),
            &boot.join("approvers.signed.json"),
            &trust_dir,
            NOW,
        )
        .unwrap();
        assert_eq!(policy.version, 1);
    }

    #[test]
    fn load_applied_adopts_rotated_root() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        let boot = dir.path().join("boot");
        let trust_dir = dir.path().join("state/trust");
        write(&boot.join("root.json"), &f.root);
        write(&boot.join("policy.signed.json"), &f.policy_v1);
        write(&boot.join("approvers.signed.json"), &f.approvers_v1);

        // TUF-style rotation: v2 root lists a NEW root key, signed by both
        // old and new (old authorizes, new self-certifies).
        let new_root_key = crypto::HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&new_root_key.public_key()),
        );
        roles.insert(
            ROLE_POLICY.to_string(),
            RoleKeys::single_hybrid(&f.policy_key.public_key()),
        );
        roles.insert(
            ROLE_APPROVER_SET.to_string(),
            RoleKeys::single_hybrid(&f.approver_key.public_key()),
        );
        let root_v2 = RootMetadata {
            version: 2,
            expires_at: 4_102_444_800,
            roles,
            tls_spki_pins: vec![],
        };
        let signed_v2 =
            SignedMetadata::sign(&root_v2, ROLE_ROOT, &[f.root_key.clone(), new_root_key]).unwrap();
        let refresher = TrustRefresher::new(&dir.path().join("state"), "http://unused");
        refresher.persist_doc("root.json", &signed_v2).unwrap();

        let (trust, _, _, _) = load_applied(
            &boot.join("root.json"),
            &boot.join("policy.signed.json"),
            &boot.join("approvers.signed.json"),
            &trust_dir,
            NOW,
        )
        .unwrap();
        assert_eq!(trust.root().version, 2);
    }

    #[test]
    fn persist_doc_roundtrips() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        let refresher = TrustRefresher::new(&dir.path().join("state"), "http://unused");
        refresher
            .persist_doc("policy.signed.json", &f.policy_v1)
            .unwrap();
        let back = read_signed(&refresher.dir.join("policy.signed.json"))
            .unwrap()
            .unwrap();
        assert_eq!(back.payload, f.policy_v1.payload);
    }
}
