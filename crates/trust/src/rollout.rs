//! Signed targets metadata for agent/module updates (§11, §16 Phase 7).
//!
//! Releases are published in signed metadata under the `module-signer` role.
//! Rollout is staged by deterministic per-agent buckets (canary → staged →
//! stable) so no server-side state decides who gets a build. A `revoked` release
//! is the fleet-wide kill switch: agents running it roll back to the previous
//! binary/module. Automatic canary halt is decided from an error-rate threshold.

use crate::{SignedMetadata, Trust, TrustError, ROLE_MODULE_SIGNER};
use serde::{Deserialize, Serialize};

fn default_halt_permille() -> u16 {
    20
}

fn default_canary_permille() -> u16 {
    10
}

fn default_staged_permille() -> u16 {
    100
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Agent,
    Module,
}

impl TargetKind {
    /// Stable lowercase tag used in repository paths.
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Agent => "agent",
            TargetKind::Module => "module",
        }
    }
}

/// Release ring. Agents are assigned to a ring by bucket; a release is only
/// offered to agents whose ring is at least as early as the release's ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ring {
    Canary,
    Staged,
    Stable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutPlan {
    /// Agents in bucket `[0, canary_permille)` are canary.
    #[serde(default = "default_canary_permille")]
    pub canary_permille: u16,
    /// Agents in `[canary_permille, staged_permille)` are staged.
    #[serde(default = "default_staged_permille")]
    pub staged_permille: u16,
    /// Halt the canary when its error rate reaches this threshold.
    #[serde(default = "default_halt_permille")]
    pub canary_halt_permille: u16,
}

impl Default for RolloutPlan {
    fn default() -> Self {
        Self {
            canary_permille: default_canary_permille(),
            staged_permille: default_staged_permille(),
            canary_halt_permille: default_halt_permille(),
        }
    }
}

impl RolloutPlan {
    pub fn validate(&self) -> Result<(), TrustError> {
        if self.canary_permille > self.staged_permille || self.staged_permille > 1000 {
            return Err(TrustError::Malformed(format!(
                "invalid rollout plan: canary {} staged {}",
                self.canary_permille, self.staged_permille
            )));
        }
        Ok(())
    }

    pub fn ring_for_bucket(&self, bucket: u16) -> Ring {
        if bucket < self.canary_permille {
            Ring::Canary
        } else if bucket < self.staged_permille {
            Ring::Staged
        } else {
            Ring::Stable
        }
    }

    pub fn ring_for_agent(&self, agent_id: &str) -> Ring {
        self.ring_for_bucket(agent_bucket_permille(agent_id))
    }
}

/// Deterministic per-agent bucket in `[0, 1000)`, derived from a hash of the
/// stable agent id (which is itself derived from the identity public key).
pub fn agent_bucket_permille(agent_id: &str) -> u16 {
    let digest = crypto::sha256(agent_id.as_bytes());
    (u16::from_be_bytes([digest[0], digest[1]]) % 1000) as u16
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRelease {
    /// Artifact name, e.g. `safe-endpoint-agent` or a module name.
    pub name: String,
    pub version: String,
    /// Lowercase hex SHA-256 of the artifact.
    pub sha256: String,
    pub length: u64,
    pub kind: TargetKind,
    pub ring: Ring,
    /// Fleet-wide kill switch for this exact version.
    #[serde(default)]
    pub revoked: bool,
}

impl TargetRelease {
    fn valid_hash(&self) -> bool {
        matches!(hex::decode(&self.sha256), Ok(bytes) if bytes.len() == 32)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetsMetadata {
    pub version: u64,
    pub expires_at: i64,
    #[serde(default)]
    pub plan: RolloutPlan,
    /// Base URL of the artifact repository, e.g.
    /// `https://mirror.example/targets`. Signed, so the control plane — not
    /// local agent config — decides where bytes come from. Artifact integrity
    /// is enforced by each release's sha256/length pin regardless of transport.
    #[serde(default)]
    pub repository_base: Option<String>,
    pub releases: Vec<TargetRelease>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RolloutDecision {
    /// Nothing to do (already current, or no eligible newer release).
    UpToDate,
    /// Install this release.
    Update(TargetRelease),
    /// The running version is revoked; revert to the kept previous build.
    Rollback,
}

impl TargetsMetadata {
    pub fn validate(&self, now: i64) -> Result<(), TrustError> {
        if now > self.expires_at {
            return Err(TrustError::Expired);
        }
        self.plan.validate()?;
        if let Some(base) = &self.repository_base {
            if !(base.starts_with("https://") || base.starts_with("http://")) {
                return Err(TrustError::Malformed(
                    "repository_base must be an http(s) URL".into(),
                ));
            }
        }
        for release in &self.releases {
            if !release.valid_hash() {
                return Err(TrustError::Malformed(format!(
                    "release {} {} has an invalid sha256",
                    release.name, release.version
                )));
            }
            if !release
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                || release.name.is_empty()
                || !release
                    .version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
                || release.version.is_empty()
            {
                return Err(TrustError::Malformed(format!(
                    "release {} {} has a name/version unsafe for repository paths",
                    release.name, release.version
                )));
            }
        }
        Ok(())
    }

    /// URL a fetcher should GET for this release:
    /// `{repository_base}/targets/{kind}/{name}/{version}`. Returns `None`
    /// when no repository base is configured.
    pub fn artifact_url(&self, release: &TargetRelease) -> Option<String> {
        let base = self.repository_base.as_deref()?.trim_end_matches('/');
        Some(format!(
            "{base}/targets/{}/{}/{}",
            release.kind.as_str(),
            release.name,
            release.version
        ))
    }

    pub fn is_revoked(&self, kind: TargetKind, name: &str, version: &str) -> bool {
        self.releases
            .iter()
            .any(|r| r.kind == kind && r.name == name && r.version == version && r.revoked)
    }

    /// Whether `release`'s ring is eligible for `agent_id` under this plan.
    /// Used by rollback paths that must not install a ring-gated version.
    pub fn release_eligible_for(&self, release: &TargetRelease, agent_id: &str) -> bool {
        ring_eligible(self.plan.ring_for_agent(agent_id), release.ring)
    }

    /// Decide what an agent should run. Updates only go forward; a revoked
    /// running version always triggers a rollback.
    pub fn select(
        &self,
        kind: TargetKind,
        name: &str,
        agent_id: &str,
        current_version: &str,
    ) -> RolloutDecision {
        if self.is_revoked(kind, name, current_version) {
            return RolloutDecision::Rollback;
        }
        let agent_ring = self.plan.ring_for_agent(agent_id);
        let best = self
            .releases
            .iter()
            .filter(|r| {
                r.kind == kind && r.name == name && !r.revoked && ring_eligible(agent_ring, r.ring)
            })
            .max_by(|a, b| compare_release_versions(&a.version, &b.version));

        match best {
            Some(release)
                if compare_release_versions(&release.version, current_version)
                    == std::cmp::Ordering::Greater =>
            {
                RolloutDecision::Update(release.clone())
            }
            _ => RolloutDecision::UpToDate,
        }
    }

    pub fn sign(&self, keys: &[crypto::HybridSecretKey]) -> Result<SignedMetadata, TrustError> {
        SignedMetadata::sign(self, ROLE_MODULE_SIGNER, keys)
    }
}

fn ring_eligible(agent: Ring, release: Ring) -> bool {
    match agent {
        Ring::Canary => matches!(release, Ring::Canary | Ring::Staged | Ring::Stable),
        Ring::Staged => matches!(release, Ring::Staged | Ring::Stable),
        Ring::Stable => matches!(release, Ring::Stable),
    }
}

/// Compare dotted-integer release versions (`1.4.2`). Non-numeric segments are
/// ignored, and missing trailing components are treated as zero.
fn compare_release_versions(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(version: &str) -> Vec<u64> {
        version
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().unwrap_or(u64::MAX))
            .collect()
    }
    let left = parts(a);
    let right = parts(b);
    for index in 0..left.len().max(right.len()) {
        let x = left.get(index).copied().unwrap_or(0);
        let y = right.get(index).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

/// Error rate in per-mille, clamped to 1000.
pub fn error_rate_permille(failures: u64, total: u64) -> u16 {
    if total == 0 {
        return 0;
    }
    let rate = failures.saturating_mul(1000) / total;
    rate.min(1000) as u16
}

/// Automatic canary halt: halt when the error rate reaches the threshold.
pub fn should_halt_canary(failures: u64, total: u64, threshold_permille: u16) -> bool {
    error_rate_permille(failures, total) >= threshold_permille
}

impl Trust {
    /// Verify and decode targets metadata under the `module-signer` role.
    pub fn targets_metadata(&self, signed: &SignedMetadata) -> Result<TargetsMetadata, TrustError> {
        let bytes = self.verify_role_metadata(ROLE_MODULE_SIGNER, signed)?;
        serde_json::from_slice(&bytes).map_err(|e| TrustError::Malformed(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RoleKeys, RootMetadata, SignedMetadata, ROLE_ROOT};
    use std::collections::BTreeMap;

    fn release(version: &str, ring: Ring, revoked: bool) -> TargetRelease {
        TargetRelease {
            name: "safe-endpoint-agent".into(),
            version: version.into(),
            sha256: "aa".repeat(32),
            length: 1024,
            kind: TargetKind::Agent,
            ring,
            revoked,
        }
    }

    fn metadata(plan: RolloutPlan, releases: Vec<TargetRelease>) -> TargetsMetadata {
        TargetsMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            plan,
            repository_base: None,
            releases,
        }
    }

    #[test]
    fn ring_boundaries() {
        let plan = RolloutPlan {
            canary_permille: 10,
            staged_permille: 100,
            canary_halt_permille: 20,
        };
        assert_eq!(plan.ring_for_bucket(0), Ring::Canary);
        assert_eq!(plan.ring_for_bucket(9), Ring::Canary);
        assert_eq!(plan.ring_for_bucket(10), Ring::Staged);
        assert_eq!(plan.ring_for_bucket(99), Ring::Staged);
        assert_eq!(plan.ring_for_bucket(100), Ring::Stable);
        assert_eq!(plan.ring_for_bucket(999), Ring::Stable);
    }

    #[test]
    fn bucket_is_deterministic() {
        assert_eq!(
            agent_bucket_permille("AGENT"),
            agent_bucket_permille("AGENT")
        );
        assert!(agent_bucket_permille("AGENT") < 1000);
    }

    #[test]
    fn invalid_plan_is_rejected() {
        let plan = RolloutPlan {
            canary_permille: 200,
            staged_permille: 100,
            ..RolloutPlan::default()
        };
        assert!(plan.validate().is_err());
        let too_big = RolloutPlan {
            canary_permille: 10,
            staged_permille: 1001,
            ..RolloutPlan::default()
        };
        assert!(too_big.validate().is_err());
    }

    #[test]
    fn canary_agents_receive_new_release() {
        let plan = RolloutPlan {
            canary_permille: 1000,
            staged_permille: 1000,
            canary_halt_permille: 20,
        };
        let meta = metadata(plan, vec![release("1.2.0", Ring::Canary, false)]);
        match meta.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.1.0") {
            RolloutDecision::Update(r) => assert_eq!(r.version, "1.2.0"),
            other => panic!("expected update, got {other:?}"),
        }
    }

    #[test]
    fn stable_agents_do_not_get_canary_release() {
        let plan = RolloutPlan {
            canary_permille: 0,
            staged_permille: 0,
            canary_halt_permille: 20,
        };
        let meta = metadata(plan, vec![release("1.2.0", Ring::Canary, false)]);
        assert_eq!(
            meta.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.1.0"),
            RolloutDecision::UpToDate
        );

        let meta = metadata(
            RolloutPlan {
                canary_permille: 0,
                staged_permille: 0,
                canary_halt_permille: 20,
            },
            vec![release("1.3.0", Ring::Stable, false)],
        );
        match meta.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.1.0") {
            RolloutDecision::Update(r) => assert_eq!(r.version, "1.3.0"),
            other => panic!("expected update, got {other:?}"),
        }
    }

    #[test]
    fn revoked_running_version_triggers_rollback() {
        let plan = RolloutPlan {
            canary_permille: 1000,
            staged_permille: 1000,
            canary_halt_permille: 20,
        };
        let meta = metadata(plan, vec![release("1.2.0", Ring::Canary, true)]);
        assert_eq!(
            meta.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.2.0"),
            RolloutDecision::Rollback
        );
    }

    #[test]
    fn never_downgrades_and_prefers_highest() {
        let plan = RolloutPlan {
            canary_permille: 1000,
            staged_permille: 1000,
            canary_halt_permille: 20,
        };
        let meta = metadata(
            plan,
            vec![
                release("1.2.0", Ring::Canary, false),
                release("1.3.0", Ring::Canary, false),
            ],
        );
        // Already ahead of the published targets: stay put.
        assert_eq!(
            meta.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.9.0"),
            RolloutDecision::UpToDate
        );
        // Otherwise pick the highest published version.
        match meta.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.1.0") {
            RolloutDecision::Update(r) => assert_eq!(r.version, "1.3.0"),
            other => panic!("expected update, got {other:?}"),
        }
    }

    #[test]
    fn canary_halt_threshold() {
        assert!(!should_halt_canary(1, 100, 20));
        assert!(should_halt_canary(3, 100, 20));
        assert!(should_halt_canary(100, 100, 20));
        assert!(!should_halt_canary(0, 0, 20));
        assert_eq!(error_rate_permille(5, 10), 500);
        assert_eq!(error_rate_permille(20, 10), 1000);
    }

    #[test]
    fn repository_base_builds_artifact_urls() {
        let plan = RolloutPlan::default();
        let mut meta = metadata(plan, vec![release("1.2.0", Ring::Stable, false)]);
        assert!(meta.artifact_url(&meta.releases[0]).is_none());
        meta.repository_base = Some("https://mirror.example/base/".into());
        assert_eq!(
            meta.artifact_url(&meta.releases[0]).unwrap(),
            "https://mirror.example/base/targets/agent/safe-endpoint-agent/1.2.0"
        );
        assert!(meta.validate(1_700_000_000).is_ok());
    }

    #[test]
    fn repository_base_and_release_paths_are_validated() {
        let plan = RolloutPlan::default();
        let mut meta = metadata(plan, vec![release("1.2.0", Ring::Stable, false)]);
        meta.repository_base = Some("ftp://mirror".into());
        assert!(meta.validate(1_700_000_000).is_err());
        meta.repository_base = Some("https://mirror".into());

        let mut bad_name = release("1.2.0", Ring::Stable, false);
        bad_name.name = "../escape".into();
        let mut meta = metadata(plan, vec![bad_name]);
        meta.repository_base = Some("https://mirror".into());
        assert!(meta.validate(1_700_000_000).is_err());

        let mut bad_version = release("1.2.0", Ring::Stable, false);
        bad_version.version = "1.0/../../x".into();
        meta = metadata(plan, vec![bad_version]);
        meta.repository_base = Some("https://mirror".into());
        assert!(meta.validate(1_700_000_000).is_err());
    }

    #[test]
    fn validate_rejects_bad_hash_and_expiry() {
        let plan = RolloutPlan::default();
        let mut bad = release("1.2.0", Ring::Canary, false);
        bad.sha256 = "not-hex".into();
        let meta = metadata(plan, vec![bad]);
        assert!(meta.validate(1_700_000_000).is_err());

        let meta = metadata(
            RolloutPlan::default(),
            vec![release("1.2.0", Ring::Canary, false)],
        );
        assert!(meta.validate(5_000_000_000).is_err());
        assert!(meta.validate(1_700_000_000).is_ok());
    }

    fn trust_with_module_key(key: &crypto::HybridSecretKey) -> Trust {
        let root_key = crypto::HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&root_key.public_key()),
        );
        roles.insert(
            ROLE_MODULE_SIGNER.to_string(),
            RoleKeys::single_hybrid(&key.public_key()),
        );
        let root = RootMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            roles,
            tls_spki_pins: vec![],
        };
        let signed = SignedMetadata::sign(&root, ROLE_ROOT, &[root_key]).unwrap();
        Trust::new(&signed, 1_700_000_000).unwrap()
    }

    #[test]
    fn signed_targets_verify_under_module_signer() {
        let key = crypto::HybridSecretKey::generate();
        let trust = trust_with_module_key(&key);
        let meta = metadata(
            RolloutPlan::default(),
            vec![release("1.2.0", Ring::Canary, false)],
        );
        let signed = meta.sign(&[key]).unwrap();
        let verified = trust.targets_metadata(&signed).unwrap();
        assert_eq!(verified.releases.len(), 1);
    }

    #[test]
    fn targets_signed_by_wrong_key_are_rejected() {
        let key = crypto::HybridSecretKey::generate();
        let other = crypto::HybridSecretKey::generate();
        let trust = trust_with_module_key(&key);
        let meta = metadata(
            RolloutPlan::default(),
            vec![release("1.2.0", Ring::Canary, false)],
        );
        let signed = meta.sign(&[other]).unwrap();
        assert!(matches!(
            trust.targets_metadata(&signed),
            Err(TrustError::Threshold { .. })
        ));
    }
}
