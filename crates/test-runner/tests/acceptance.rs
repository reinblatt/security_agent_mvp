//! Acceptance tests mirroring REBUILD_SPEC §15 for the parts verifiable without
//! the Docker lab: job envelope checks, approval verification (including the
//! compromised-control-plane drill), replay protection, audit chaining and
//! attribution, and typed action safety.
//!
//! Transport/TLS, TUF/WASM and VM patch/rollback tests require the lab and are
//! tracked separately (see docs/STATUS.md).

use crypto::{Ed25519SecretKey, HybridSecretKey};
use proto::{
    Action, ActionParams, ApplyPatchParams, DiagnoseParams, Envelope, FetchFileParams, JobBody,
    PatchHostParams, PatchScope, Principal, PrincipalKind, RestartServiceParams,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use trust::{
    Approver, ApproverSet, PolicyBundle, RoleKeys, RootMetadata, SignedMetadata, ROLE_JOB_SIGNER,
    ROLE_ROOT,
};

const TENANT: &str = "tenant-a";
const ENV: &str = "prod";
const RP_ID: &str = "localhost";
const ORIGIN: &str = "https://localhost";

fn now() -> i64 {
    1_700_000_000
}

fn unique(tag: &str) -> PathBuf {
    static CTR: AtomicUsize = AtomicUsize::new(0);
    let n = CTR.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("se-test-{}-{}-{}", tag, std::process::id(), n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Fixture {
    signer_key: HybridSecretKey,
    agent_key: HybridSecretKey,
    agent_id: String,
    trust: trust::Trust,
    policy: PolicyBundle,
    approver_set: ApproverSet,
    approver: Ed25519SecretKey,
    approver_id: String,
}

impl Fixture {
    fn new() -> Self {
        let signer_key = HybridSecretKey::generate();
        let agent_key = HybridSecretKey::generate();
        let agent_id = agent::agent_id(&agent_key.public_key());

        let root_key = HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&root_key.public_key()),
        );
        roles.insert(
            ROLE_JOB_SIGNER.to_string(),
            RoleKeys::single_hybrid(&signer_key.public_key()),
        );
        let root = RootMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            roles,
            tls_spki_pins: vec![],
        };
        let root_signed = SignedMetadata::sign(&root, ROLE_ROOT, &[root_key]).unwrap();
        let trust = trust::Trust::new(&root_signed, now()).unwrap();

        let policy = PolicyBundle {
            version: 1,
            tenant_id: TENANT.into(),
            env: ENV.into(),
            allowed_actions: vec![
                Action::DiagnoseHost,
                Action::Inventory,
                Action::VulnAssess,
                Action::FetchFile,
                Action::PatchHost,
                Action::ApplyPatch,
                Action::RollbackPatch,
                Action::RestartService,
                Action::DeployUpatch,
            ],
            allowed_services: vec!["nginx".into()],
            allowed_files: vec!["/etc/os-release".into(), "/var/log/*".into()],
            allowed_patch_scopes: vec![PatchScope::Security, PatchScope::All],
            allowed_packages: vec![],
        };

        let approver = Ed25519SecretKey::generate();
        let approver_pub = approver.public_key().to_bytes();
        let approver_id = "alice".to_string();
        let approver_set = ApproverSet {
            version: 1,
            tenant_id: TENANT.into(),
            approvers: vec![Approver {
                approver_id: approver_id.clone(),
                key_id: crypto::key_id(&approver_pub),
                alg: "eddsa".into(),
                public_key: proto::b64_encode(&approver_pub),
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
            env_thresholds: BTreeMap::from([(ENV.to_string(), 1u32)]),
            rp_id: RP_ID.into(),
            origin: ORIGIN.into(),
        };

        Self {
            signer_key,
            agent_key,
            agent_id,
            trust,
            policy,
            approver_set,
            approver,
            approver_id,
        }
    }

    fn ctx(&self) -> agent::AcceptanceContext<'_> {
        agent::AcceptanceContext {
            own_agent_id: &self.agent_id,
            tenant_id: TENANT,
            env: ENV,
            now: now(),
            trust: &self.trust,
            policy: &self.policy,
            approver_set: &self.approver_set,
        }
    }

    fn seen(&self, tag: &str) -> agent::SeenSet {
        let dir = unique(tag);
        agent::SeenSet::open(dir.join("seen.json")).unwrap()
    }

    fn body(
        &self,
        action: Action,
        params: ActionParams,
        requested_by: Principal,
        issued_at: i64,
        ttl: i64,
    ) -> JobBody {
        signer::JobSigner::build_body(
            TENANT,
            &self.agent_id,
            action,
            params,
            requested_by,
            None,
            1,
            1,
            issued_at,
            ttl,
        )
        .unwrap()
    }

    fn sign(&self, body: &JobBody) -> Envelope {
        signer::JobSigner::single(self.signer_key.clone())
            .sign(body)
            .unwrap()
    }

    fn sign_with(&self, body: &JobBody, approvals: Vec<proto::Approval>) -> Envelope {
        signer::JobSigner::single(self.signer_key.clone())
            .sign_with_approvals(body, approvals)
            .unwrap()
    }

    fn ai_requester() -> Principal {
        Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        }
    }

    fn human_requester(id: &str) -> Principal {
        Principal {
            kind: PrincipalKind::Human,
            id: id.to_string(),
        }
    }

    /// Build a valid EdDSA WebAuthn assertion bound to a job payload.
    fn assertion(
        &self,
        approver: &Ed25519SecretKey,
        approver_id: &str,
        payload: &[u8],
        flags: u8,
        origin: &str,
    ) -> proto::Approval {
        let challenge = proto::approval_challenge(payload);
        let mut auth = Vec::new();
        auth.extend_from_slice(&crypto::sha256(RP_ID.as_bytes()));
        auth.push(flags);
        auth.extend_from_slice(&0u32.to_be_bytes());
        let client = serde_json::json!({
            "type": "webauthn.get",
            "challenge": proto::b64url_encode(&challenge),
            "origin": origin,
        });
        let client_bytes = serde_json::to_vec(&client).unwrap();
        let mut signed = auth.clone();
        signed.extend_from_slice(&crypto::sha256(&client_bytes));
        let sig = approver.sign(&signed);
        proto::Approval {
            approver_id: approver_id.to_string(),
            key_id: approver.public_key().key_id(),
            authenticator_data: proto::b64url_encode(&auth),
            client_data_json: proto::b64url_encode(&client_bytes),
            signature: proto::b64url_encode(&sig),
        }
    }

    fn valid_assertion(&self, body: &JobBody) -> proto::Approval {
        self.assertion(
            &self.approver,
            &self.approver_id,
            &body.canonical_bytes(),
            0x05, // UP | UV
            ORIGIN,
        )
    }
}

fn sign_raw(body: &JobBody, key: &HybridSecretKey) -> Envelope {
    let payload = body.canonical_bytes();
    let message = proto::job_signing_message(&payload);
    let signatures = key
        .sign(&message)
        .into_iter()
        .map(|hs| proto::EnvelopeSignature {
            role: ROLE_JOB_SIGNER.to_string(),
            alg: hs.alg,
            key_id: hs.key_id,
            sig: proto::b64_encode(&hs.sig),
        })
        .collect();
    Envelope {
        envelope_version: proto::ENVELOPE_VERSION,
        payload: proto::b64_encode(&payload),
        signatures,
        approvals: vec![],
    }
}

fn diagnose(f: &Fixture) -> JobBody {
    f.body(
        Action::DiagnoseHost,
        ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
        Fixture::ai_requester(),
        now(),
        300,
    )
}

// ---------------------------------------------------------------------------
// Job acceptance (§15 "Jobs")
// ---------------------------------------------------------------------------

#[test]
fn unsigned_envelope_is_bad_signature() {
    let f = Fixture::new();
    let mut env = f.sign(&diagnose(&f));
    env.signatures.clear();
    let mut seen = f.seen("unsigned");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::BadSignature)
    );
}

#[test]
fn unknown_signer_key_is_bad_signature() {
    let f = Fixture::new();
    let attacker = HybridSecretKey::generate();
    let env = sign_raw(&diagnose(&f), &attacker);
    let mut seen = f.seen("unknown");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::BadSignature)
    );
}

#[test]
fn stripping_ml_dsa_is_bad_signature() {
    let f = Fixture::new();
    let mut env = f.sign(&diagnose(&f));
    env.signatures
        .retain(|s| s.alg != proto::SigAlgorithm::MlDsa65);
    let mut seen = f.seen("no-mldsa");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::BadSignature)
    );
}

#[test]
fn wrong_agent_is_refused() {
    let f = Fixture::new();
    let mut body = diagnose(&f);
    body.agent_id = "SOMEONE-ELSE".into();
    let env = sign_raw(&body, &f.signer_key);
    let mut seen = f.seen("wrong-agent");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::WrongAgent)
    );
}

#[test]
fn wrong_tenant_is_refused() {
    let f = Fixture::new();
    let mut body = diagnose(&f);
    body.tenant_id = "tenant-b".into();
    let env = sign_raw(&body, &f.signer_key);
    let mut seen = f.seen("wrong-tenant");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::WrongTenant)
    );
}

#[test]
fn expired_and_overlong_are_refused() {
    let f = Fixture::new();
    // Expired: issued well in the past.
    let expired = f.body(
        Action::DiagnoseHost,
        ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
        Fixture::ai_requester(),
        now() - 2000,
        300,
    );
    let env = sign_raw(&expired, &f.signer_key);
    let mut seen = f.seen("expired");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::Expired)
    );

    // Lifetime > 900s, signed by the legitimate signer (bypass planner clamp).
    let mut overlong = diagnose(&f);
    overlong.expires_at = overlong.issued_at + 1000;
    let env = sign_raw(&overlong, &f.signer_key);
    let mut seen = f.seen("overlong");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::Expired)
    );
}

#[test]
fn replay_is_refused_including_after_restart() {
    let f = Fixture::new();
    let env = f.sign(&diagnose(&f));

    let dir = unique("replay");
    let seen_path = dir.join("seen.json");

    let mut seen = agent::SeenSet::open(&seen_path).unwrap();
    let first = agent::evaluate(&f.ctx(), &env, &mut seen);
    assert!(first.is_ok());
    seen.commit().unwrap();

    // Same process: replay.
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::Replay)
    );

    // Restart: reload persisted seen-set, replay still refused.
    let mut reloaded = agent::SeenSet::open(&seen_path).unwrap();
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut reloaded).err(),
        Some(agent::Refusal::Replay)
    );
}

// ---------------------------------------------------------------------------
// Approval verification (§15 "Jobs", §9.3)
// ---------------------------------------------------------------------------

fn restart_body(f: &Fixture, requester: Principal) -> JobBody {
    f.body(
        Action::RestartService,
        ActionParams::RestartService(RestartServiceParams {
            name: "nginx".into(),
        }),
        requester,
        now(),
        300,
    )
}

#[test]
fn mutating_without_approval_is_refused() {
    let f = Fixture::new();
    let env = f.sign(&restart_body(&f, Fixture::ai_requester()));
    let mut seen = f.seen("no-approval");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalMissing)
    );
}

#[test]
fn valid_human_approval_accepts_mutation() {
    let f = Fixture::new();
    let body = restart_body(&f, Fixture::ai_requester());
    let approval = f.valid_assertion(&body);
    let env = f.sign_with(&body, vec![approval]);
    let mut seen = f.seen("good-approval");
    let accepted = agent::evaluate(&f.ctx(), &env, &mut seen).unwrap();
    assert_eq!(accepted.body.action, Action::RestartService);
    assert_eq!(accepted.approvers, vec![f.approver_id.clone()]);
}

#[test]
fn approval_from_unknown_key_is_invalid() {
    let f = Fixture::new();
    let body = restart_body(&f, Fixture::ai_requester());
    let mallory = Ed25519SecretKey::generate();
    let forged = f.assertion(&mallory, "mallory", &body.canonical_bytes(), 0x05, ORIGIN);
    let env = f.sign_with(&body, vec![forged]);
    let mut seen = f.seen("unknown-approver");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalInvalid)
    );
}

#[test]
fn ai_principal_cannot_approve() {
    let f = Fixture::new();
    let body = restart_body(&f, Fixture::ai_requester());
    let ai_key = Ed25519SecretKey::generate();
    let forged = f.assertion(&ai_key, "ai-1", &body.canonical_bytes(), 0x05, ORIGIN);
    let env = f.sign_with(&body, vec![forged]);
    let mut seen = f.seen("ai-approve");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalInvalid)
    );
}

#[test]
fn requester_self_approval_is_refused() {
    let f = Fixture::new();
    let body = restart_body(&f, Fixture::human_requester(&f.approver_id.clone()));
    let approval = f.valid_assertion(&body);
    let env = f.sign_with(&body, vec![approval]);
    let mut seen = f.seen("self-approval");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::SelfApproval)
    );
}

#[test]
fn approval_bound_to_wrong_challenge_is_invalid() {
    let f = Fixture::new();
    let body = restart_body(&f, Fixture::ai_requester());
    // Bind the assertion to a different payload.
    let other = diagnose(&f).canonical_bytes();
    let approval = f.assertion(&f.approver, &f.approver_id, &other, 0x05, ORIGIN);
    let env = f.sign_with(&body, vec![approval]);
    let mut seen = f.seen("wrong-challenge");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalInvalid)
    );
}

#[test]
fn approval_without_user_verification_is_invalid() {
    let f = Fixture::new();
    let body = restart_body(&f, Fixture::ai_requester());
    // Flags: UP only (0x01), missing UV (0x04).
    let approval = f.assertion(
        &f.approver,
        &f.approver_id,
        &body.canonical_bytes(),
        0x01,
        ORIGIN,
    );
    let env = f.sign_with(&body, vec![approval]);
    let mut seen = f.seen("no-uv");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalInvalid)
    );
}

#[test]
fn approval_from_wrong_origin_is_invalid() {
    let f = Fixture::new();
    let body = restart_body(&f, Fixture::ai_requester());
    let approval = f.assertion(
        &f.approver,
        &f.approver_id,
        &body.canonical_bytes(),
        0x05,
        "https://evil.example",
    );
    let env = f.sign_with(&body, vec![approval]);
    let mut seen = f.seen("wrong-origin");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalInvalid)
    );
}

// ---------------------------------------------------------------------------
// Compromised control-plane drill (§15)
// ---------------------------------------------------------------------------

#[test]
fn compromised_control_plane_cannot_force_mutation() {
    let f = Fixture::new();

    // Attacker controls the signer and the DB: they build a mutating job and
    // mark it "approved", but cannot produce a human WebAuthn assertion.
    let body = restart_body(&f, Fixture::ai_requester());
    let env = f.sign(&body); // valid job-signer signature, no approval
    let mut seen = f.seen("compromised-none");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalMissing)
    );

    // Attacker fabricates an approval with their own key.
    let attacker = Ed25519SecretKey::generate();
    let forged = f.assertion(&attacker, "attacker", &body.canonical_bytes(), 0x05, ORIGIN);
    let env = f.sign_with(&body, vec![forged]);
    let mut seen = f.seen("compromised-forged");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ApprovalInvalid)
    );
}

// ---------------------------------------------------------------------------
// Policy + action safety (§15)
// ---------------------------------------------------------------------------

#[test]
fn restart_of_non_allowlisted_service_is_policy_denied_and_audited() {
    let f = Fixture::new();
    let body = f.body(
        Action::RestartService,
        ActionParams::RestartService(RestartServiceParams {
            name: "sshd".into(), // not in allowlist
        }),
        Fixture::ai_requester(),
        now(),
        300,
    );
    let approval = f.valid_assertion(&body);
    let env = f.sign_with(&body, vec![approval]);

    let dir = unique("policy-audit");
    let agent_id = f.agent_id.clone();
    let agent_key = f.agent_key.clone();
    let seen = f.seen("policy-audit-seen");
    let audit = agent::AuditLog::open(dir.join("audit.log"), agent_id.clone(), agent_key).unwrap();
    let config = agent::AgentConfig {
        agent_id,
        tenant_id: TENANT.into(),
        env: ENV.into(),
    };
    let mut processor =
        agent::Processor::new(config, f.trust, f.policy, f.approver_set, seen, audit);
    match processor.process(&env, now()).unwrap() {
        agent::Outcome::Refused(reason) => assert_eq!(reason, agent::Refusal::PolicyDenied),
        _ => panic!("expected refusal"),
    }
    let raw = std::fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(raw.contains("\"decision\":\"refused\""));
    assert!(raw.contains("policy_denied"));
}

#[test]
fn fetch_file_outside_allowlist_and_symlink_are_refused() {
    let f = Fixture::new();

    // Agent-side acceptance: non-allowlisted path.
    let body = f.body(
        Action::FetchFile,
        ActionParams::FetchFile(FetchFileParams {
            path: "/etc/shadow".into(),
        }),
        Fixture::ai_requester(),
        now(),
        300,
    );
    let env = f.sign(&body);
    let mut seen = f.seen("fetch-denied");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::PolicyDenied)
    );

    // Action layer: symlink traversal is refused even if allowlisted.
    #[cfg(unix)]
    {
        use agent_actions::ActionError;
        let dir = unique("fetch-sym");
        let target = dir.join("target");
        std::fs::write(&target, b"nope").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let policy = PolicyBundle {
            allowed_files: vec![link.to_string_lossy().to_string()],
            ..f.policy
        };
        let err = agent_actions::fetch::fetch_file(&policy, &link.to_string_lossy()).unwrap_err();
        assert!(matches!(err, ActionError::SymlinkDenied));
    }
}

#[test]
fn apply_patch_parameter_validation() {
    let f = Fixture::new();
    let body = f.body(
        Action::ApplyPatch,
        ActionParams::ApplyPatch(ApplyPatchParams {
            cve_id: "not-a-cve".into(),
            packages: vec!["openssl".into()],
        }),
        Fixture::ai_requester(),
        now(),
        300,
    );
    let approval = f.valid_assertion(&body);
    let env = f.sign_with(&body, vec![approval]);
    let mut seen = f.seen("bad-cve");
    assert_eq!(
        agent::evaluate(&f.ctx(), &env, &mut seen).err(),
        Some(agent::Refusal::ParamInvalid)
    );
}

#[test]
fn patch_scope_not_allowed_is_denied() {
    let f = Fixture::new();
    let mut policy = f.policy.clone();
    policy.allowed_patch_scopes = vec![PatchScope::Security];
    let body = f.body(
        Action::PatchHost,
        ActionParams::PatchHost(PatchHostParams {
            scope: PatchScope::All,
            window: None,
        }),
        Fixture::ai_requester(),
        now(),
        300,
    );
    let approval = f.valid_assertion(&body);
    let env = f.sign_with(&body, vec![approval]);
    let ctx = agent::AcceptanceContext {
        own_agent_id: &f.agent_id,
        tenant_id: TENANT,
        env: ENV,
        now: now(),
        trust: &f.trust,
        policy: &policy,
        approver_set: &f.approver_set,
    };
    let mut seen = f.seen("scope-denied");
    assert_eq!(
        agent::evaluate(&ctx, &env, &mut seen).err(),
        Some(agent::Refusal::PolicyDenied)
    );
}

// ---------------------------------------------------------------------------
// Audit (§15 "Audit")
// ---------------------------------------------------------------------------

#[test]
fn audit_attribution_and_tamper_detection() {
    let f = Fixture::new();
    let dir = unique("audit");
    let audit_path = dir.join("audit.log");

    // Build the job before any field is moved out of the fixture.
    let body = diagnose(&f);
    let env = f.sign(&body);

    let agent_id = f.agent_id.clone();
    let agent_key = f.agent_key.clone();
    let seen = f.seen("audit-seen");
    let audit = agent::AuditLog::open(&audit_path, agent_id.clone(), agent_key.clone()).unwrap();
    let config = agent::AgentConfig {
        agent_id: agent_id.clone(),
        tenant_id: TENANT.into(),
        env: ENV.into(),
    };
    let mut processor =
        agent::Processor::new(config, f.trust, f.policy, f.approver_set, seen, audit);

    assert!(matches!(
        processor.process(&env, now()).unwrap(),
        agent::Outcome::Accepted(_)
    ));

    // Attribution fields present.
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let entry: serde_json::Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
    for field in [
        "requested_by",
        "on_behalf_of",
        "approvers",
        "agent_id",
        "action",
        "decision",
    ] {
        assert!(entry.get(field).is_some(), "missing audit field {field}");
    }
    assert_eq!(entry["agent_id"], serde_json::json!(agent_id));
    assert_eq!(entry["decision"], serde_json::json!("accepted"));

    // Tampering with the entry breaks chain verification on reopen.
    let tampered = raw.replacen("diagnose_host", "restart_service", 1);
    std::fs::write(&audit_path, tampered).unwrap();
    assert!(agent::AuditLog::open(&audit_path, agent_id, agent_key).is_err());
}

#[test]
fn accepted_job_commits_seen_set_before_returning() {
    // §9.4 crash-consistency: `Processor::process` must persist replay state
    // before handing the job to the executor, so a crash between acceptance
    // and execution cannot allow a replay after restart.
    let f = Fixture::new();
    let body = diagnose(&f);
    let env = f.sign(&body);

    let dir = unique("seen-commit");
    let seen_path = dir.join("seen.json");
    let seen = agent::SeenSet::open(&seen_path).unwrap();
    let audit = agent::AuditLog::open(
        dir.join("audit.log"),
        f.agent_id.clone(),
        f.agent_key.clone(),
    )
    .unwrap();
    let config = agent::AgentConfig {
        agent_id: f.agent_id.clone(),
        tenant_id: TENANT.into(),
        env: ENV.into(),
    };
    let mut processor =
        agent::Processor::new(config, f.trust, f.policy, f.approver_set, seen, audit);

    assert!(matches!(
        processor.process(&env, now()).unwrap(),
        agent::Outcome::Accepted(_)
    ));

    // Durable already: a fresh SeenSet (what a restart would load) contains
    // both the job id and nonce — no commit call was needed by the caller.
    let reloaded = agent::SeenSet::open(&seen_path).unwrap();
    assert!(reloaded.contains_job(&body.job_id));
    assert!(reloaded.contains_nonce(&body.nonce));
}

// ---------------------------------------------------------------------------
// Key ceremony (§18) — lab-init fixtures are actually loadable and valid
// ---------------------------------------------------------------------------

#[test]
fn keyctl_lab_init_produces_verifiable_metadata() {
    let dir = unique("labinit");
    let layout = keyctl::lab_init(&dir).unwrap();

    let root_signed: SignedMetadata =
        serde_json::from_slice(&std::fs::read(&layout.root).unwrap()).unwrap();
    let trust = trust::Trust::new(&root_signed, now()).unwrap();
    assert_eq!(trust.root().version, 1);
    assert_eq!(trust.root().role(ROLE_ROOT).unwrap().threshold, 2);
    assert!(trust.root().role(ROLE_JOB_SIGNER).is_ok());

    let policy_signed: SignedMetadata =
        serde_json::from_slice(&std::fs::read(&layout.policy).unwrap()).unwrap();
    let policy = trust.policy_bundle(&policy_signed).unwrap();
    assert_eq!(policy.tenant_id, TENANT);
    assert!(policy.action_allowed(Action::DiagnoseHost));

    let approvers_signed: SignedMetadata =
        serde_json::from_slice(&std::fs::read(&layout.approvers).unwrap()).unwrap();
    let approvers = trust.approver_set(&approvers_signed).unwrap();
    assert_eq!(approvers.tenant_id, TENANT);
    assert!(approvers.approver("alice").is_some());

    // The approver-set metadata references a valid WebAuthn key.
    let alice = approvers.approver("alice").unwrap();
    assert!(alice.webauthn_key().is_ok());
}
