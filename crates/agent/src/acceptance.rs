//! The agent-side acceptance pipeline (§9.4). This is the security boundary:
//! every check runs locally, in order, and the first failure refuses with a
//! machine-readable reason written to the audit log.
//!
//! The control plane is untrusted for mutations. Even if an attacker fully
//! controls the API, database, and signer, they cannot produce a mutating job
//! that passes here without a WebAuthn assertion from an approver key published
//! in the signed approver set — and that assertion must be bound to the exact
//! signed payload, the tenant console origin, and the tenant RP ID.

use crate::seen::SeenSet;
use crypto::{Assertion, WebAuthnExpectations};
use proto::{
    ActionParams, Approval, Envelope, JobBody, PrincipalKind, CLOCK_SKEW_SECS,
    MAX_JOB_LIFETIME_SECS,
};
use std::collections::BTreeSet;
use trust::{ApproverSet, PolicyBundle, Trust};

/// Machine-readable refusal reasons (§9.4). `as_str` values are stable and
/// appear verbatim in the audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    BadSignature,
    WrongAgent,
    WrongTenant,
    Expired,
    NotYetValid,
    Replay,
    PolicyDenied,
    ApprovalMissing,
    ApprovalInvalid,
    SelfApproval,
    ParamInvalid,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::BadSignature => "bad_signature",
            Refusal::WrongAgent => "wrong_agent",
            Refusal::WrongTenant => "wrong_tenant",
            Refusal::Expired => "expired",
            Refusal::NotYetValid => "not_yet_valid",
            Refusal::Replay => "replay",
            Refusal::PolicyDenied => "policy_denied",
            Refusal::ApprovalMissing => "approval_missing",
            Refusal::ApprovalInvalid => "approval_invalid",
            Refusal::SelfApproval => "self_approval",
            Refusal::ParamInvalid => "param_invalid",
        }
    }
}

/// Everything the agent knows about itself and its current trust state.
pub struct AcceptanceContext<'a> {
    pub own_agent_id: &'a str,
    pub tenant_id: &'a str,
    pub env: &'a str,
    pub now: i64,
    pub trust: &'a Trust,
    pub policy: &'a PolicyBundle,
    pub approver_set: &'a ApproverSet,
}

/// A job that passed every acceptance check.
pub struct AcceptedJob {
    pub body: JobBody,
    pub payload: Vec<u8>,
    /// Distinct approver ids that verified (empty for read-only jobs).
    pub approvers: Vec<String>,
}

/// Run §9.4 steps 1–8. On success the job/nonce are recorded in `seen` but not
/// yet persisted — [`crate::Processor::process`] commits immediately after a
/// successful evaluation and before any execution. Callers using `evaluate`
/// directly (tests) must persist via [`SeenSet::commit`] themselves.
pub fn evaluate(
    ctx: &AcceptanceContext<'_>,
    envelope: &Envelope,
    seen: &mut SeenSet,
) -> Result<AcceptedJob, Refusal> {
    // 1. Envelope signatures under the current job-signer role (both algs).
    let payload = ctx
        .trust
        .verify_envelope_job_signatures(envelope)
        .map_err(|_| Refusal::BadSignature)?;
    let body = JobBody::from_canonical_bytes(&payload).map_err(|_| Refusal::ParamInvalid)?;
    // Defend against non-canonical encodings that parse but don't match bytes.
    if body.canonical_bytes() != payload {
        return Err(Refusal::ParamInvalid);
    }
    if body.validate_structure().is_err() {
        // Distinguish expiry from malformed identifiers.
        if body.expires_at <= body.issued_at
            || body.expires_at - body.issued_at > MAX_JOB_LIFETIME_SECS
        {
            return Err(Refusal::Expired);
        }
        return Err(Refusal::ParamInvalid);
    }

    // 2. Binding to this exact agent/tenant.
    if body.agent_id != ctx.own_agent_id {
        return Err(Refusal::WrongAgent);
    }
    if body.tenant_id != ctx.tenant_id {
        return Err(Refusal::WrongTenant);
    }

    // 3. Time window.
    if body.issued_at > ctx.now + CLOCK_SKEW_SECS {
        return Err(Refusal::NotYetValid);
    }
    if ctx.now > body.expires_at {
        return Err(Refusal::Expired);
    }
    if body.expires_at <= body.issued_at || body.expires_at - body.issued_at > MAX_JOB_LIFETIME_SECS
    {
        return Err(Refusal::Expired);
    }
    // No lower bound on `issued_at`: a job issued in the past is still valid
    // while `now <= expires_at` and the lifetime cap holds. The previous
    // `issued_at < now - CLOCK_SKEW` check falsely refused delayed-but-valid
    // jobs; expiry is fully determined by `expires_at` + lifetime.

    // 4. Replay: neither job_id nor nonce may have been seen.
    if seen.contains_job(&body.job_id) || seen.contains_nonce(&body.nonce) {
        return Err(Refusal::Replay);
    }

    // 5. Version currency.
    if body.policy_version < ctx.policy.version {
        return Err(Refusal::PolicyDenied);
    }
    if body.trust_version > ctx.trust.root().version {
        return Err(Refusal::PolicyDenied);
    }

    // 6. Action permitted by local signed policy.
    if !ctx.policy.action_allowed(body.action) {
        return Err(Refusal::PolicyDenied);
    }

    // 7. Independent human approval for mutating actions.
    let mut approvers = Vec::new();
    if body.action.is_mutating() {
        if envelope.approvals.is_empty() {
            return Err(Refusal::ApprovalMissing);
        }
        approvers = verify_approvals(ctx, &body, &payload, &envelope.approvals)?;
    }

    // 8. Action-specific parameter validation.
    validate_params(ctx, &body)?;

    // All checks passed: record for replay protection.
    seen.record(&body.job_id, &body.nonce, body.expires_at);

    Ok(AcceptedJob {
        body,
        payload,
        approvers,
    })
}

fn verify_approvals(
    ctx: &AcceptanceContext<'_>,
    body: &JobBody,
    payload: &[u8],
    approvals: &[Approval],
) -> Result<Vec<String>, Refusal> {
    let challenge = proto::approval_challenge(payload);
    let mut distinct: BTreeSet<String> = BTreeSet::new();

    for approval in approvals {
        let approver = ctx
            .approver_set
            .approver(&approval.approver_id)
            .ok_or(Refusal::ApprovalInvalid)?;

        // The assertion key id must match the published approver key.
        if approver.key_id != approval.key_id {
            return Err(Refusal::ApprovalInvalid);
        }
        // Recompute key id from stored public key to detect metadata mismatch.
        let pub_bytes =
            proto::b64_decode(&approver.public_key).map_err(|_| Refusal::ApprovalInvalid)?;
        if crypto::key_id(&pub_bytes) != approver.key_id {
            return Err(Refusal::ApprovalInvalid);
        }
        // Approver must be allowed to approve this action in this env.
        if !approver.may_approve(body.action, ctx.env) {
            return Err(Refusal::ApprovalInvalid);
        }
        // Separation of duties: requester (or the human on whose behalf) may not
        // approve their own job.
        if body.requested_by.kind == PrincipalKind::Human
            && body.requested_by.id == approval.approver_id
        {
            return Err(Refusal::SelfApproval);
        }
        if body.on_behalf_of.as_deref() == Some(approval.approver_id.as_str()) {
            return Err(Refusal::SelfApproval);
        }

        let key = approver
            .webauthn_key()
            .map_err(|_| Refusal::ApprovalInvalid)?;
        let auth_data = proto::b64url_decode(&approval.authenticator_data)
            .map_err(|_| Refusal::ApprovalInvalid)?;
        let client_data = proto::b64url_decode(&approval.client_data_json)
            .map_err(|_| Refusal::ApprovalInvalid)?;
        let signature =
            proto::b64url_decode(&approval.signature).map_err(|_| Refusal::ApprovalInvalid)?;

        let expected = WebAuthnExpectations {
            challenge: &challenge,
            rp_id: &ctx.approver_set.rp_id,
            origin: &ctx.approver_set.origin,
            require_user_verification: true,
        };
        crypto::verify_webauthn_assertion(
            &key,
            &Assertion {
                authenticator_data: &auth_data,
                client_data_json: &client_data,
                signature: &signature,
            },
            &expected,
        )
        .map_err(|_| Refusal::ApprovalInvalid)?;

        distinct.insert(approval.approver_id.clone());
    }

    let threshold = ctx.approver_set.threshold_for(ctx.env);
    if (distinct.len() as u32) < threshold {
        return Err(Refusal::ApprovalInvalid);
    }
    Ok(distinct.into_iter().collect())
}

fn safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-+".contains(&b))
}

fn safe_package(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:_+-".contains(&b))
}

fn valid_cve(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let mut parts = rest.splitn(2, '-');
    let year = parts.next().unwrap_or("");
    let number = parts.next().unwrap_or("");
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// Lexically normalize a path for policy comparison: drop `.` segments and
/// duplicate separators, rebuild with `/`. `..` segments are left in place —
/// [`PolicyBundle::file_allowed`] rejects them outright.
fn lexically_normalized(path: &str) -> String {
    let parts: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    let joined = parts.join("/");
    if path.starts_with('/') || path.starts_with('\\') {
        format!("/{joined}")
    } else {
        joined
    }
}

fn validate_params(ctx: &AcceptanceContext<'_>, body: &JobBody) -> Result<(), Refusal> {
    match &body.params {
        ActionParams::RestartService(p) => {
            if !safe_token(&p.name) {
                return Err(Refusal::ParamInvalid);
            }
            if !ctx.policy.service_allowed(&p.name) {
                return Err(Refusal::PolicyDenied);
            }
        }
        ActionParams::FetchFile(p) => {
            // Accept the raw spelling or its lexical normalization so
            // non-canonical forms of an allowlisted path (`/etc/./os-release`)
            // are not refused here; `fetch_file` re-checks the canonical path
            // at execution time.
            if !ctx.policy.file_allowed(&p.path)
                && !ctx.policy.file_allowed(&lexically_normalized(&p.path))
            {
                return Err(Refusal::PolicyDenied);
            }
        }
        ActionParams::PatchHost(p) => {
            if !ctx.policy.patch_scope_allowed(p.scope) {
                return Err(Refusal::PolicyDenied);
            }
            if let Some(window) = p.window {
                if window <= body.issued_at {
                    return Err(Refusal::ParamInvalid);
                }
            }
        }
        ActionParams::ApplyPatch(p) => {
            if !valid_cve(&p.cve_id) || p.packages.is_empty() {
                return Err(Refusal::ParamInvalid);
            }
            for pkg in &p.packages {
                if !safe_package(pkg) {
                    return Err(Refusal::ParamInvalid);
                }
                if !ctx.policy.allowed_packages.is_empty()
                    && !ctx.policy.allowed_packages.iter().any(|x| x == pkg)
                {
                    return Err(Refusal::PolicyDenied);
                }
            }
        }
        ActionParams::RollbackPatch(p) => {
            if !safe_token(&p.snapshot_id) {
                return Err(Refusal::ParamInvalid);
            }
        }
        ActionParams::DeployUpatch(p) => {
            let manifest = proto::b64_decode(&p.manifest).map_err(|_| Refusal::ParamInvalid)?;
            if manifest.is_empty() {
                return Err(Refusal::ParamInvalid);
            }
        }
        // Read-only or no-parameter actions.
        ActionParams::DiagnoseHost(_)
        | ActionParams::Inventory(_)
        | ActionParams::VulnAssess(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::*;

    fn now() -> i64 {
        1_700_000_000
    }

    fn job_signer() -> crypto::HybridSecretKey {
        crypto::HybridSecretKey::generate()
    }

    /// Build a trust store whose job-signer role is this key.
    fn trust_with(signer: &crypto::HybridPublicKey) -> Trust {
        use std::collections::BTreeMap;
        let root_key = crypto::HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            trust::ROLE_ROOT.to_string(),
            trust::RoleKeys::single_hybrid(&root_key.public_key()),
        );
        roles.insert(
            trust::ROLE_JOB_SIGNER.to_string(),
            trust::RoleKeys::single_hybrid(signer),
        );
        let root = trust::RootMetadata {
            version: 1,
            expires_at: 4_000_000_000,
            roles,
            tls_spki_pins: vec![],
        };
        let signed = trust::SignedMetadata::sign(&root, trust::ROLE_ROOT, &[root_key]).unwrap();
        Trust::new(&signed, now()).unwrap()
    }

    fn policy() -> PolicyBundle {
        PolicyBundle {
            version: 1,
            tenant_id: "tenant-a".into(),
            env: "prod".into(),
            allowed_actions: vec![
                Action::DiagnoseHost,
                Action::Inventory,
                Action::FetchFile,
                Action::RestartService,
            ],
            allowed_services: vec!["nginx".into()],
            allowed_files: vec!["/var/log/*".into()],
            allowed_patch_scopes: vec![],
            allowed_packages: vec![],
        }
    }

    #[test]
    fn read_only_job_accepted() {
        let signer_key = job_signer();
        let trust = trust_with(&signer_key.public_key());
        let pol = policy();
        let approver_set = ApproverSet {
            version: 1,
            tenant_id: "tenant-a".into(),
            approvers: vec![],
            env_thresholds: Default::default(),
            rp_id: "localhost".into(),
            origin: "https://localhost".into(),
        };
        let body = signer::JobSigner::build_body(
            "tenant-a",
            "AGENT",
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
            Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai-1".into(),
            },
            None,
            1,
            1,
            now(),
            300,
        )
        .unwrap();
        let env = signer::JobSigner::single(signer_key).sign(&body).unwrap();
        let ctx = AcceptanceContext {
            own_agent_id: "AGENT",
            tenant_id: "tenant-a",
            env: "prod",
            now: now(),
            trust: &trust,
            policy: &pol,
            approver_set: &approver_set,
        };
        let mut seen = SeenSet::open(std::env::temp_dir().join("acc-seen-1.json")).unwrap();
        let ok = evaluate(&ctx, &env, &mut seen).unwrap();
        assert_eq!(ok.body.action, Action::DiagnoseHost);
    }

    #[test]
    fn wrong_agent_refused() {
        let signer_key = job_signer();
        let trust = trust_with(&signer_key.public_key());
        let pol = policy();
        let approver_set = ApproverSet {
            version: 1,
            tenant_id: "tenant-a".into(),
            approvers: vec![],
            env_thresholds: Default::default(),
            rp_id: "localhost".into(),
            origin: "https://localhost".into(),
        };
        let body = signer::JobSigner::build_body(
            "tenant-a",
            "AGENT-B",
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
            Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai-1".into(),
            },
            None,
            1,
            1,
            now(),
            300,
        )
        .unwrap();
        let env = signer::JobSigner::single(signer_key).sign(&body).unwrap();
        let ctx = AcceptanceContext {
            own_agent_id: "AGENT-A",
            tenant_id: "tenant-a",
            env: "prod",
            now: now(),
            trust: &trust,
            policy: &pol,
            approver_set: &approver_set,
        };
        let mut seen = SeenSet::open(std::env::temp_dir().join("acc-seen-2.json")).unwrap();
        assert_eq!(
            evaluate(&ctx, &env, &mut seen).err(),
            Some(Refusal::WrongAgent)
        );
    }

    #[test]
    fn mutating_without_approval_refused() {
        let signer_key = job_signer();
        let trust = trust_with(&signer_key.public_key());
        let pol = policy();
        let approver_set = ApproverSet {
            version: 1,
            tenant_id: "tenant-a".into(),
            approvers: vec![],
            env_thresholds: Default::default(),
            rp_id: "localhost".into(),
            origin: "https://localhost".into(),
        };
        let body = signer::JobSigner::build_body(
            "tenant-a",
            "AGENT",
            Action::RestartService,
            ActionParams::RestartService(RestartServiceParams {
                name: "nginx".into(),
            }),
            Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai-1".into(),
            },
            None,
            1,
            1,
            now(),
            300,
        )
        .unwrap();
        let env = signer::JobSigner::single(signer_key).sign(&body).unwrap();
        let ctx = AcceptanceContext {
            own_agent_id: "AGENT",
            tenant_id: "tenant-a",
            env: "prod",
            now: now(),
            trust: &trust,
            policy: &pol,
            approver_set: &approver_set,
        };
        let mut seen = SeenSet::open(std::env::temp_dir().join("acc-seen-3.json")).unwrap();
        assert_eq!(
            evaluate(&ctx, &env, &mut seen).err(),
            Some(Refusal::ApprovalMissing)
        );
    }

    #[test]
    fn delayed_but_unexpired_job_is_accepted() {
        // Regression: `issued_at < now - CLOCK_SKEW` used to refuse jobs that
        // were issued a few minutes ago but still inside their validity
        // window. Only `expires_at` (plus the lifetime cap) bounds validity.
        let signer_key = job_signer();
        let trust = trust_with(&signer_key.public_key());
        let pol = policy();
        let approver_set = ApproverSet {
            version: 1,
            tenant_id: "tenant-a".into(),
            approvers: vec![],
            env_thresholds: Default::default(),
            rp_id: "localhost".into(),
            origin: "https://localhost".into(),
        };
        // Issued 5 minutes ago, valid for 10 more minutes (lifetime 900s cap).
        let issued = now() - 300;
        let body = signer::JobSigner::build_body(
            "tenant-a",
            "AGENT",
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
            Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai-1".into(),
            },
            None,
            1,
            1,
            issued,
            600,
        )
        .unwrap();
        let env = signer::JobSigner::single(signer_key).sign(&body).unwrap();
        let ctx = AcceptanceContext {
            own_agent_id: "AGENT",
            tenant_id: "tenant-a",
            env: "prod",
            now: now(),
            trust: &trust,
            policy: &pol,
            approver_set: &approver_set,
        };
        let mut seen = SeenSet::open(std::env::temp_dir().join("acc-seen-delayed.json")).unwrap();
        let ok = evaluate(&ctx, &env, &mut seen).unwrap();
        assert_eq!(ok.body.job_id, body.job_id);
    }

    #[test]
    fn non_canonical_fetch_path_accepted_when_target_allowlisted() {
        // "/./" spelling of an allowlisted path must not be refused at
        // acceptance; fetch_file re-checks the canonical path at execution.
        let signer_key = job_signer();
        let trust = trust_with(&signer_key.public_key());
        let mut pol = policy();
        pol.allowed_files = vec!["/etc/os-release".into()];
        let approver_set = ApproverSet {
            version: 1,
            tenant_id: "tenant-a".into(),
            approvers: vec![],
            env_thresholds: Default::default(),
            rp_id: "localhost".into(),
            origin: "https://localhost".into(),
        };
        let body = signer::JobSigner::build_body(
            "tenant-a",
            "AGENT",
            Action::FetchFile,
            ActionParams::FetchFile(FetchFileParams {
                path: "/etc/./os-release".into(),
            }),
            Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai-1".into(),
            },
            None,
            1,
            1,
            now(),
            300,
        )
        .unwrap();
        let env = signer::JobSigner::single(signer_key).sign(&body).unwrap();
        let ctx = AcceptanceContext {
            own_agent_id: "AGENT",
            tenant_id: "tenant-a",
            env: "prod",
            now: now(),
            trust: &trust,
            policy: &pol,
            approver_set: &approver_set,
        };
        let mut seen = SeenSet::open(std::env::temp_dir().join("acc-seen-noncanon.json")).unwrap();
        assert!(evaluate(&ctx, &env, &mut seen).is_ok());
    }
}
