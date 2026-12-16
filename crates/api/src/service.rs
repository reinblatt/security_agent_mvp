use crate::jobs::{Job, JobError, JobState};
use crate::mcp;
use crate::nvd::{NvdSeed, PatchCatalog};
use crate::rbac::{Permission, Rbac, RbacError};
use crate::vuln::{Finding, Package, PatchCandidate};
use proto::{ActionParams, Envelope, JobBody, Principal};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use trust::ApproverSet;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("unknown tool: {0}")]
    UnknownTool(String),
    #[error("invalid params: {0}")]
    InvalidParams(String),
    #[error("rbac: {0}")]
    Rbac(#[from] RbacError),
    #[error("job: {0}")]
    Job(#[from] JobError),
    #[error("not found")]
    NotFound,
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("approval: {0}")]
    Approval(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct JobRecord {
    pub id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub env: String,
    pub action: proto::Action,
    pub params: ActionParams,
    pub requested_by: Principal,
    pub on_behalf_of: Option<String>,
    pub state: JobState,
    pub created_at: i64,
    pub updated_at: i64,
    pub console_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope: Option<Envelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvals: Vec<proto::Approval>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProposeRequest {
    pub tenant_id: String,
    pub agent_id: String,
    pub env: String,
    pub params: serde_json::Value,
    pub requested_by: Principal,
    #[serde(default)]
    pub on_behalf_of: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProposeResponse {
    pub job_id: String,
    pub state: JobState,
    pub console_url: String,
}

#[derive(Clone)]
pub struct ApiService {
    store: Arc<Mutex<BTreeMap<String, JobRecord>>>,
    /// Canonical JobBody prepared for a mutating job before the WebAuthn
    /// ceremony starts. The console signs a challenge over these exact bytes,
    /// and the signer signs the same bytes (§9.3). Kept in memory for the lab;
    /// production persists it alongside the job.
    pending: Arc<Mutex<BTreeMap<String, JobBody>>>,
    rbac: Arc<Mutex<Rbac>>,
    console_base_url: String,
    pub policy_version: u64,
    pub trust_version: u64,
    approver_set: Option<ApproverSet>,
}

impl ApiService {
    pub fn new(
        console_base_url: impl Into<String>,
        policy_version: u64,
        trust_version: u64,
    ) -> Self {
        Self {
            store: Arc::new(Mutex::new(BTreeMap::new())),
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            rbac: Arc::new(Mutex::new(Rbac::new())),
            console_base_url: console_base_url.into(),
            policy_version,
            trust_version,
            approver_set: None,
        }
    }

    pub fn set_approver_set(&mut self, set: ApproverSet) {
        self.approver_set = Some(set);
    }

    /// WebAuthn RP configuration the console must use for the assertion.
    pub fn webauthn_config(&self) -> Option<(String, String)> {
        self.approver_set
            .as_ref()
            .map(|s| (s.rp_id.clone(), s.origin.clone()))
    }

    /// Prepare the canonical JobBody and its WebAuthn challenge for a mutating
    /// job. Repeated calls return the **same** body so the console displays
    /// exactly what the authenticator signs and what the signer signs (§9.3).
    pub fn prepare_approval(&self, job_id: &str, now: i64) -> Result<(JobBody, String), ApiError> {
        if let Some(body) = self.pending.lock().unwrap().get(job_id) {
            let challenge = hex::encode(proto::approval_challenge(&body.canonical_bytes()));
            return Ok((body.clone(), challenge));
        }
        let rec = self.get_job(job_id).ok_or(ApiError::NotFound)?;
        if !rec.action.is_mutating() || rec.state != JobState::AwaitingApproval {
            return Err(ApiError::BadRequest("job is not awaiting approval".into()));
        }
        let body = JobBody {
            job_id: rec.id.clone(),
            nonce: random_hex_128(),
            tenant_id: rec.tenant_id.clone(),
            agent_id: rec.agent_id.clone(),
            action: rec.action,
            params: rec.params.clone(),
            issued_at: now,
            expires_at: now + 900,
            requested_by: rec.requested_by.clone(),
            on_behalf_of: rec.on_behalf_of.clone(),
            policy_version: self.policy_version,
            trust_version: self.trust_version,
        };
        body.validate_structure()
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        let challenge = hex::encode(proto::approval_challenge(&body.canonical_bytes()));
        self.pending
            .lock()
            .unwrap()
            .insert(job_id.to_string(), body.clone());
        Ok((body, challenge))
    }

    pub fn grant(&self, principal: Principal, permission: Permission) -> Result<(), RbacError> {
        self.rbac.lock().unwrap().grant(principal, permission)
    }

    pub fn get_job(&self, id: &str) -> Option<JobRecord> {
        self.store.lock().unwrap().get(id).cloned()
    }

    pub fn propose(
        &self,
        tool: &str,
        req: ProposeRequest,
        now: i64,
    ) -> Result<ProposeResponse, ApiError> {
        let prepared = mcp::prepare(tool, req.params).map_err(|e| match e {
            mcp::McpError::UnknownTool(t) => ApiError::UnknownTool(t),
            mcp::McpError::InvalidParams(t, m) => ApiError::InvalidParams(format!("{t}: {m}")),
        })?;
        {
            let rbac = self.rbac.lock().unwrap();
            rbac.authorize(&req.requested_by, &Permission::Propose(prepared.action))?;
        }
        let job_id = random_hex_128();
        let mut job = Job::new(job_id.clone(), prepared.action, now);
        job.pass_policy_gate(now)?;
        let record = JobRecord {
            id: job_id.clone(),
            tenant_id: req.tenant_id,
            agent_id: req.agent_id,
            env: req.env,
            action: prepared.action,
            params: prepared.params,
            requested_by: req.requested_by,
            on_behalf_of: req.on_behalf_of,
            state: job.state(),
            created_at: now,
            updated_at: now,
            console_url: format!(
                "{}/jobs/{}",
                self.console_base_url.trim_end_matches('/'),
                job_id
            ),
            envelope: None,
            approvals: Vec::new(),
        };
        let resp = ProposeResponse {
            job_id: record.id.clone(),
            state: record.state,
            console_url: record.console_url.clone(),
        };
        self.store.lock().unwrap().insert(record.id.clone(), record);
        Ok(resp)
    }

    /// Approve a mutating job (legacy path without WebAuthn assertions).
    /// Returns the JobBody to be signed; caller attaches signature via signer service.
    pub fn approve(
        &self,
        job_id: &str,
        approver: &Principal,
        env: &str,
        now: i64,
    ) -> Result<JobBody, ApiError> {
        let rec = self.get_job(job_id).ok_or(ApiError::NotFound)?;
        if !rec.action.is_mutating() {
            return Err(ApiError::BadRequest("job is not mutating".into()));
        }
        if rec.state != JobState::AwaitingApproval {
            return Err(ApiError::BadRequest(format!(
                "job is {}",
                rec.state.as_str()
            )));
        }
        {
            let rbac = self.rbac.lock().unwrap();
            rbac.authorize(approver, &Permission::approve(rec.action, env))?;
        }
        if &rec.requested_by == approver {
            return Err(ApiError::BadRequest("self_approval".into()));
        }
        let body = JobBody {
            job_id: rec.id.clone(),
            nonce: random_hex_128(),
            tenant_id: rec.tenant_id.clone(),
            agent_id: rec.agent_id.clone(),
            action: rec.action,
            params: rec.params.clone(),
            issued_at: now,
            expires_at: now + 900,
            requested_by: rec.requested_by.clone(),
            on_behalf_of: rec.on_behalf_of.clone(),
            policy_version: self.policy_version,
            trust_version: self.trust_version,
        };
        body.validate_structure()
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        Ok(body)
    }

    /// Approve with WebAuthn assertions (Phase 5). Verifies assertions against
    /// the configured ApproverSet, enforces RBAC and separation of duties.
    pub fn approve_with_assertions(
        &self,
        job_id: &str,
        env: &str,
        now: i64,
        assertions: &[proto::Approval],
    ) -> Result<(JobBody, Vec<proto::Approval>), ApiError> {
        let rec = self.get_job(job_id).ok_or(ApiError::NotFound)?;
        if !rec.action.is_mutating() {
            return Err(ApiError::BadRequest("job is not mutating".into()));
        }
        if rec.state != JobState::AwaitingApproval {
            return Err(ApiError::BadRequest(format!(
                "job is {}",
                rec.state.as_str()
            )));
        }
        let set = self
            .approver_set
            .as_ref()
            .ok_or_else(|| ApiError::Approval("approver set not configured".into()))?;
        if assertions.is_empty() {
            return Err(ApiError::Approval("approval_missing".into()));
        }
        // If the console already prepared a body, use those exact bytes so the
        // authenticator signature and the signer signature cover the same job.
        let body = match self.pending.lock().unwrap().get(job_id).cloned() {
            Some(body) => body,
            None => JobBody {
                job_id: rec.id.clone(),
                nonce: random_hex_128(),
                tenant_id: rec.tenant_id.clone(),
                agent_id: rec.agent_id.clone(),
                action: rec.action,
                params: rec.params.clone(),
                issued_at: now,
                expires_at: now + 900,
                requested_by: rec.requested_by.clone(),
                on_behalf_of: rec.on_behalf_of.clone(),
                policy_version: self.policy_version,
                trust_version: self.trust_version,
            },
        };
        body.validate_structure()
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        let payload = body.canonical_bytes();
        let challenge = proto::approval_challenge(&payload);
        self.pending
            .lock()
            .unwrap()
            .insert(job_id.to_string(), body.clone());
        let mut verified = Vec::new();
        for a in assertions {
            let approver = set
                .approver(&a.approver_id)
                .ok_or_else(|| ApiError::Approval("approval_invalid".into()))?;
            if !approver.may_approve(rec.action, env) {
                return Err(ApiError::Approval("approval_invalid".into()));
            }
            // RBAC: approver principal must be human and allowed
            let principal = Principal {
                kind: proto::PrincipalKind::Human,
                id: approver.approver_id.clone(),
            };
            if self
                .rbac
                .lock()
                .unwrap()
                .authorize(&principal, &Permission::approve(rec.action, env))
                .is_err()
            {
                return Err(ApiError::Approval("approval_invalid".into()));
            }
            if rec.requested_by == principal {
                return Err(ApiError::Approval("self_approval".into()));
            }
            let key = approver
                .webauthn_key()
                .map_err(|_| ApiError::Approval("approval_invalid".into()))?;
            crypto::verify_webauthn_approval(
                &key,
                &a.authenticator_data,
                &a.client_data_json,
                &a.signature,
                &challenge,
                &set.rp_id,
                &set.origin,
            )
            .map_err(|_| ApiError::Approval("approval_invalid".into()))?;
            verified.push(a.clone());
        }
        let threshold = set.threshold_for(env) as usize;
        if verified.len() < threshold {
            return Err(ApiError::Approval("approval_missing".into()));
        }
        Ok((body, verified))
    }

    pub fn mark_approved(
        &self,
        job_id: &str,
        envelope: Envelope,
        now: i64,
    ) -> Result<JobRecord, ApiError> {
        self.mark_approved_with_approvals(job_id, envelope, Vec::new(), now)
    }

    pub fn mark_approved_with_approvals(
        &self,
        job_id: &str,
        envelope: Envelope,
        approvals: Vec<proto::Approval>,
        now: i64,
    ) -> Result<JobRecord, ApiError> {
        let mut guard = self.store.lock().unwrap();
        let rec = guard.get_mut(job_id).ok_or(ApiError::NotFound)?;
        let mut job = Job::new(rec.id.clone(), rec.action, rec.created_at);
        if rec.state == JobState::AwaitingApproval {
            job.restore(rec.state, rec.updated_at, Vec::new());
        } else {
            return Err(ApiError::BadRequest(format!(
                "job is {}",
                rec.state.as_str()
            )));
        }
        job.transition(JobState::Approved, now, None)?;
        rec.state = job.state();
        rec.updated_at = job.updated_at();
        rec.envelope = Some(envelope);
        rec.approvals = approvals;
        Ok(rec.clone())
    }

    /// Phase 8: assess vulnerabilities from inventory using a loaded seed+catalog.
    pub fn assess_vulns(
        &self,
        inventory: &[Package],
        seed: &NvdSeed,
        catalog: &PatchCatalog,
    ) -> (Vec<Finding>, Vec<PatchCandidate>) {
        catalog.assess_and_plan(seed, inventory)
    }
}

fn random_hex_128() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::{Action, Principal, PrincipalKind};
    use serde_json::json;

    fn ai() -> Principal {
        Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        }
    }
    fn human() -> Principal {
        Principal {
            kind: PrincipalKind::Human,
            id: "alice".into(),
        }
    }

    #[test]
    fn ai_proposes_mutating_job_human_sees_awaiting_approval() {
        let svc = ApiService::new("https://console.local", 1, 1);
        svc.grant(ai(), Permission::Propose(Action::RestartService))
            .unwrap();
        svc.grant(human(), Permission::approve(Action::RestartService, "prod"))
            .unwrap();

        let resp = svc
            .propose(
                "restart_service",
                ProposeRequest {
                    tenant_id: "t1".into(),
                    agent_id: "a1".into(),
                    env: "prod".into(),
                    params: json!({"name":"nginx"}),
                    requested_by: ai(),
                    on_behalf_of: Some("alice".into()),
                },
                100,
            )
            .unwrap();
        assert_eq!(resp.state, JobState::AwaitingApproval);
        let job = svc.get_job(&resp.job_id).unwrap();
        assert_eq!(job.state, JobState::AwaitingApproval);
        assert!(job.console_url.contains(&resp.job_id));

        let err = svc.approve(&resp.job_id, &ai(), "prod", 110).unwrap_err();
        assert!(matches!(err, ApiError::Rbac(_)));

        let body = svc.approve(&resp.job_id, &human(), "prod", 110).unwrap();
        assert_eq!(body.action, Action::RestartService);
        assert_eq!(body.agent_id, "a1");
    }

    #[test]
    fn self_approval_denied() {
        let svc = ApiService::new("https://console.local", 1, 1);
        let alice = human();
        svc.grant(alice.clone(), Permission::Propose(Action::RestartService))
            .unwrap();
        svc.grant(
            alice.clone(),
            Permission::approve(Action::RestartService, "prod"),
        )
        .unwrap();
        let resp = svc
            .propose(
                "restart_service",
                ProposeRequest {
                    tenant_id: "t1".into(),
                    agent_id: "a1".into(),
                    env: "prod".into(),
                    params: json!({"name":"nginx"}),
                    requested_by: alice.clone(),
                    on_behalf_of: None,
                },
                100,
            )
            .unwrap();
        let err = svc.approve(&resp.job_id, &alice, "prod", 110).unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(m) if m == "self_approval"));
    }

    #[test]
    fn assess_vulns_uses_seed_and_catalog() {
        let svc = ApiService::new("https://console.local", 1, 1);
        let seed = NvdSeed::from_json(include_bytes!("../testdata/nvd_seed.json")).unwrap();
        let catalog =
            PatchCatalog::from_json(include_bytes!("../testdata/patch_catalog.json")).unwrap();
        let inv = vec![Package {
            name: "openssl".into(),
            version: "3.0.2".into(),
        }];
        let (findings, candidates) = svc.assess_vulns(&inv, &seed, &catalog);
        assert!(!findings.is_empty());
        assert!(!candidates.is_empty());
    }

    #[test]
    fn approve_with_assertions_requires_approver_set() {
        let svc = ApiService::new("https://console.local", 1, 1);
        svc.grant(ai(), Permission::Propose(Action::RestartService))
            .unwrap();
        let resp = svc
            .propose(
                "restart_service",
                ProposeRequest {
                    tenant_id: "t1".into(),
                    agent_id: "a1".into(),
                    env: "prod".into(),
                    params: json!({"name":"nginx"}),
                    requested_by: ai(),
                    on_behalf_of: None,
                },
                100,
            )
            .unwrap();
        let err = svc
            .approve_with_assertions(&resp.job_id, "prod", 110, &[])
            .unwrap_err();
        assert!(matches!(err, ApiError::Approval(m) if m.contains("approver set")));
    }

    #[test]
    fn approve_with_assertions_rejects_empty_assertions() {
        let mut svc = ApiService::new("https://console.local", 1, 1);
        svc.set_approver_set(trust::ApproverSet {
            version: 1,
            tenant_id: "t1".into(),
            approvers: vec![],
            env_thresholds: Default::default(),
            rp_id: "localhost".into(),
            origin: "https://console.local".into(),
        });
        svc.grant(ai(), Permission::Propose(Action::RestartService))
            .unwrap();
        let resp = svc
            .propose(
                "restart_service",
                ProposeRequest {
                    tenant_id: "t1".into(),
                    agent_id: "a1".into(),
                    env: "prod".into(),
                    params: json!({"name":"nginx"}),
                    requested_by: ai(),
                    on_behalf_of: None,
                },
                100,
            )
            .unwrap();
        let err = svc
            .approve_with_assertions(&resp.job_id, "prod", 110, &[])
            .unwrap_err();
        assert!(matches!(err, ApiError::Approval(m) if m == "approval_missing"));
    }

    #[test]
    fn read_only_job_is_approved_immediately() {
        let svc = ApiService::new("https://console.local", 1, 1);
        svc.grant(ai(), Permission::Propose(Action::Inventory))
            .unwrap();
        let resp = svc
            .propose(
                "inventory",
                ProposeRequest {
                    tenant_id: "t1".into(),
                    agent_id: "a1".into(),
                    env: "prod".into(),
                    params: json!({}),
                    requested_by: ai(),
                    on_behalf_of: None,
                },
                100,
            )
            .unwrap();
        assert_eq!(resp.state, JobState::Approved);
    }
}
