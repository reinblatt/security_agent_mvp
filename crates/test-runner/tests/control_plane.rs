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
