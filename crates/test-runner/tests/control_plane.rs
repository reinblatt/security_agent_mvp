//! Control-plane domain integration (§9.5, §12, §12.3).
//!
//! Exercises the Phase 4/6/8 logic end to end without HTTP: MCP request shaping,
//! RBAC, the job state machine, CVE matching and patch-catalog selection.

use api::{
    jobs::{Job, JobState},
    mcp, rbac, vuln,
};
use proto::{Action, Principal, PrincipalKind};
use serde_json::json;

fn ai() -> Principal {
    Principal {
        kind: PrincipalKind::AiAgent,
        id: "ai-1".into(),
    }
}

fn human(id: &str) -> Principal {
    Principal {
        kind: PrincipalKind::Human,
        id: id.into(),
    }
}

#[test]
fn propose_approve_dispatch_flow() {
    let mut access = rbac::Rbac::new();
    access
        .grant(ai(), rbac::Permission::Propose(Action::PatchHost))
        .unwrap();
    access
        .grant(
            human("alice@tenant"),
            rbac::Permission::approve(Action::PatchHost, "prod"),
        )
        .unwrap();

    // AI may propose but can never be granted approval.
    assert!(access.can(&ai(), &rbac::Permission::Propose(Action::PatchHost)));
    assert_eq!(
        access
            .grant(ai(), rbac::Permission::approve(Action::PatchHost, "prod"))
            .unwrap_err(),
        rbac::RbacError::NonHumanApprover
    );
    assert!(!access.can(&ai(), &rbac::Permission::approve(Action::PatchHost, "prod")));
    assert!(access.can(
        &human("alice@tenant"),
        &rbac::Permission::approve(Action::PatchHost, "prod")
    ));

    // MCP prepares an awaiting-approval mutating job.
    let req = mcp::prepare("patch_host", json!({ "scope": "security" })).unwrap();
    assert!(req.mutating);
    let mut job = Job::new("job-1", req.action, 1_700_000_000);
    job.pass_policy_gate(1_700_000_001).unwrap();
    assert_eq!(job.state(), JobState::AwaitingApproval);
    assert_eq!(req.state_after_policy, JobState::AwaitingApproval);

    // Human approval lets it proceed; the job completes.
    job.transition(JobState::Approved, 1_700_000_002, None)
        .unwrap();
    job.transition(JobState::Dispatched, 1_700_000_003, None)
        .unwrap();
    job.transition(JobState::Running, 1_700_000_004, None)
        .unwrap();
    job.transition(JobState::Succeeded, 1_700_000_005, None)
        .unwrap();
    assert_eq!(job.state(), JobState::Succeeded);
}

#[test]
fn vuln_to_patch_candidate_flow() {
    let inventory = vec![
        vuln::Package {
            name: "openssl".into(),
            version: "3.0.2".into(),
        },
        vuln::Package {
            name: "libfoo".into(),
            version: "1.4.0".into(),
        },
    ];
    let cve = vuln::CveRecord {
        id: "CVE-2024-0001".into(),
        cvss_x10: 99,
        severity: vuln::Severity::Critical,
        affects: vec![vuln::PackageRange {
            package: "openssl".into(),
            introduced: Some("3.0.0".into()),
            fixed: Some("3.0.5".into()),
        }],
    };
    let findings = vuln::assess(&inventory, &[cve]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].package, "openssl");

    let catalog = vec![
        vuln::PatchEntry {
            cve_id: "CVE-2024-0001".into(),
            package: "openssl".into(),
            fixed_version: "3.0.5".into(),
            hot_patch: false,
            reboot_required: true,
        },
        vuln::PatchEntry {
            cve_id: "CVE-2024-0001".into(),
            package: "openssl".into(),
            fixed_version: "3.0.6".into(),
            hot_patch: true,
            reboot_required: false,
        },
    ];
    let candidates = vuln::patch_candidates(&findings, &catalog);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].target_version, "3.0.6");

    // The candidate feeds the mutating apply_patch tool with typed params.
    let params = candidates[0].apply_params();
    let req = mcp::prepare("apply_patch", serde_json::to_value(&params).unwrap()).unwrap();
    assert_eq!(req.action, Action::ApplyPatch);
    assert!(req.mutating);
    assert_eq!(req.state_after_policy, JobState::AwaitingApproval);
}

#[test]
fn staged_rollout_and_kill_switch() {
    use std::collections::BTreeMap;
    use trust::{
        Ring, RoleKeys, RolloutDecision, RolloutPlan, RootMetadata, SignedMetadata, TargetKind,
        TargetRelease, TargetsMetadata, ROLE_MODULE_SIGNER, ROLE_ROOT,
    };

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
    let trust = trust::Trust::new(&signed_root, 1_700_000_000).unwrap();

    let release = |version: &str, ring: Ring, revoked: bool| TargetRelease {
        name: "safe-endpoint-agent".into(),
        version: version.into(),
        sha256: "aa".repeat(32),
        length: 1024,
        kind: TargetKind::Agent,
        ring,
        revoked,
    };

    // Canary cohort (all agents) receives 1.2.0.
    let canary_plan = RolloutPlan {
        canary_permille: 1000,
        staged_permille: 1000,
        canary_halt_permille: 20,
    };
    let meta = TargetsMetadata {
        version: 1,
        expires_at: 4_102_444_800,
        plan: canary_plan,
        repository_base: None,
        releases: vec![release("1.2.0", Ring::Canary, false)],
    };
    let signed = meta.sign(std::slice::from_ref(&module_key)).unwrap();
    let verified = trust.targets_metadata(&signed).unwrap();
    assert_eq!(
        verified.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.1.0"),
        RolloutDecision::Update(release("1.2.0", Ring::Canary, false))
    );

    // Stable agents never see the canary build.
    let stable_plan = RolloutPlan {
        canary_permille: 0,
        staged_permille: 0,
        canary_halt_permille: 20,
    };
    let stable = TargetsMetadata {
        version: 1,
        expires_at: 4_102_444_800,
        plan: stable_plan,
        repository_base: None,
        releases: vec![release("1.2.0", Ring::Canary, false)],
    };
    assert_eq!(
        stable.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.1.0"),
        RolloutDecision::UpToDate
    );

    // Kill switch: revoking 1.2.0 forces a rollback for anyone running it.
    let halted = TargetsMetadata {
        version: 2,
        expires_at: 4_102_444_800,
        plan: RolloutPlan {
            canary_permille: 1000,
            staged_permille: 1000,
            canary_halt_permille: 20,
        },
        repository_base: None,
        releases: vec![release("1.2.0", Ring::Canary, true)],
    };
    let signed = halted.sign(&[module_key]).unwrap();
    let verified = trust.targets_metadata(&signed).unwrap();
    assert_eq!(
        verified.select(TargetKind::Agent, "safe-endpoint-agent", "AGENT", "1.2.0"),
        RolloutDecision::Rollback
    );

    // Canary auto-halt trips above the threshold.
    assert!(trust::should_halt_canary(3, 100, 20));
    assert!(!trust::should_halt_canary(1, 100, 20));
}
