use crate::jobs::{Job, JobError, JobState};
use crate::mcp;
use crate::rbac::{Permission, Rbac, RbacError};
use proto::{ActionParams, Envelope, JobBody, Principal};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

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
    rbac: Arc<Mutex<Rbac>>,
    console_base_url: String,
    pub policy_version: u64,
    pub trust_version: u64,
}

impl ApiService {
    pub fn new(
        console_base_url: impl Into<String>,
        policy_version: u64,
        trust_version: u64,
    ) -> Self {
        Self {
            store: Arc::new(Mutex::new(BTreeMap::new())),
            rbac: Arc::new(Mutex::new(Rbac::new())),
            console_base_url: console_base_url.into(),
            policy_version,
            trust_version,
        }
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
        };
        let resp = ProposeResponse {
            job_id: record.id.clone(),
            state: record.state,
            console_url: record.console_url.clone(),
        };
        self.store.lock().unwrap().insert(record.id.clone(), record);
        Ok(resp)
    }

    /// Approve a mutating job. Enforces RBAC and separation of duties.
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

    pub fn mark_approved(
        &self,
        job_id: &str,
        envelope: Envelope,
        now: i64,
    ) -> Result<JobRecord, ApiError> {
        let mut guard = self.store.lock().unwrap();
        let rec = guard.get_mut(job_id).ok_or(ApiError::NotFound)?;
        let mut job = Job::new(rec.id.clone(), rec.action, rec.created_at);
        // Reconstruct by replaying allowed transition from stored state.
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
        Ok(rec.clone())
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
