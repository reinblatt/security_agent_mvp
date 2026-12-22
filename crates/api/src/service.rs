use crate::jobs::{Job, JobError, JobState};
use crate::mcp;
use crate::nvd::{NvdSeed, PatchCatalog};
use crate::rbac::{Grant, Permission, Rbac, RbacError};
use crate::store::{ApiStore, AuditEvent, MemoryStore};
use crate::vuln::{Finding, Package, PatchCandidate};
use proto::{Action, ActionParams, Envelope, JobBody, Principal};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, RwLock};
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
    #[error("storage: {0}")]
    Storage(String),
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
    store: Arc<dyn ApiStore>,
    rbac: Arc<Mutex<Rbac>>,
    console_base_url: String,
    pub policy_version: u64,
    pub trust_version: u64,
    approver_set: Option<ApproverSet>,
    // Behind locks so seed/catalog can be ingested after startup (§12.3).
    vuln_seed: Arc<RwLock<Option<NvdSeed>>>,
    patch_catalog: Arc<RwLock<Option<PatchCatalog>>>,
}

impl ApiService {
    pub fn new(
        console_base_url: impl Into<String>,
        policy_version: u64,
        trust_version: u64,
    ) -> Self {
        Self::with_store(
            Arc::new(MemoryStore::default()),
            console_base_url,
            policy_version,
            trust_version,
        )
    }

    pub fn with_store(
        store: Arc<dyn ApiStore>,
        console_base_url: impl Into<String>,
        policy_version: u64,
        trust_version: u64,
    ) -> Self {
        Self {
            store,
            rbac: Arc::new(Mutex::new(Rbac::new())),
            console_base_url: console_base_url.into(),
            policy_version,
            trust_version,
            approver_set: None,
            vuln_seed: Arc::new(RwLock::new(None)),
            patch_catalog: Arc::new(RwLock::new(None)),
        }
    }

    pub async fn load_grants(&self) -> Result<(), ApiError> {
        let grants = self.store.list_grants().await?;
        let rbac = Rbac::from_grants(grants)?;
        *self.rbac.lock().unwrap() = rbac;
        Ok(())
    }

    pub fn set_approver_set(&mut self, set: ApproverSet) {
        self.approver_set = Some(set);
    }

    /// Load the NVD seed and curated patch catalog used by
    /// [`Self::assess_loaded`] (§12.3). Replaces any previously loaded data.
    pub fn set_vuln_data(&self, seed: NvdSeed, catalog: PatchCatalog) {
        self.set_seed(seed);
        self.set_catalog(catalog);
    }

    /// Replace the NVD seed only; assessment still fails closed until a patch
    /// catalog is also loaded.
    pub fn set_seed(&self, seed: NvdSeed) {
        *self.vuln_seed.write().unwrap() = Some(seed);
    }

    /// Replace the patch catalog only; assessment still fails closed until an
    /// NVD seed is also loaded.
    pub fn set_catalog(&self, catalog: PatchCatalog) {
        *self.patch_catalog.write().unwrap() = Some(catalog);
    }

    /// Assess an inventory against the loaded seed+catalog. Fails closed when
    /// vuln data was not configured.
    pub fn assess_loaded(
        &self,
        inventory: &[Package],
    ) -> Result<(Vec<Finding>, Vec<PatchCandidate>), ApiError> {
        let seed = self.vuln_seed.read().unwrap().clone();
        let catalog = self.patch_catalog.read().unwrap().clone();
        match (seed, catalog) {
            (Some(seed), Some(catalog)) => Ok(self.assess_vulns(inventory, &seed, &catalog)),
            _ => Err(ApiError::BadRequest("vuln data not configured".into())),
        }
    }

    /// Authorize a principal for a permission (used by HTTP handlers that gate
    /// endpoints on RBAC rather than the propose/approve flow).
    pub fn authorize(
        &self,
        principal: &Principal,
        permission: &Permission,
    ) -> Result<(), ApiError> {
        self.rbac
            .lock()
            .unwrap()
            .authorize(principal, permission)
            .map_err(ApiError::from)
    }

    /// WebAuthn RP configuration the console must use for the assertion.
    pub fn webauthn_config(&self) -> Option<(String, String)> {
        self.approver_set
            .as_ref()
            .map(|s| (s.rp_id.clone(), s.origin.clone()))
    }

    /// base64url credential IDs of registered authenticators allowed to
    /// approve `action` in `env`. The console pins these in
    /// `allowCredentials` so the browser only offers provisioned passkeys.
    pub fn allow_credentials(&self, action: Action, env: &str) -> Vec<String> {
        self.approver_set
            .as_ref()
            .map(|s| {
                s.approvers
                    .iter()
                    .filter(|a| a.may_approve(action, env))
                    .filter_map(|a| a.credential_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Prepare the canonical JobBody and its WebAuthn challenge for a mutating
    /// job. Repeated calls return the **same** body so the console displays
    /// exactly what the authenticator signs and what the signer signs (§9.3).
    pub async fn prepare_approval(
        &self,
        job_id: &str,
        now: i64,
    ) -> Result<(JobBody, String), ApiError> {
        if let Some(body) = self.store.get_pending(job_id).await? {
            let challenge = hex::encode(proto::approval_challenge(&body.canonical_bytes()));
            return Ok((body, challenge));
        }
        let rec = self.get_job(job_id).await?.ok_or(ApiError::NotFound)?;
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
        self.store.insert_pending(job_id, &body).await?;
        self.audit(now, &rec, "approval_challenge", None, Vec::new())
            .await?;
        Ok((body, challenge))
    }

    /// Prepare the signed payload for an automatically-approved read-only job.
    pub async fn prepare_read_only(&self, job_id: &str, now: i64) -> Result<JobBody, ApiError> {
        if let Some(body) = self.store.get_pending(job_id).await? {
            return Ok(body);
        }
        let rec = self.get_job(job_id).await?.ok_or(ApiError::NotFound)?;
        if rec.action.is_mutating() || rec.state != JobState::Approved {
            return Err(ApiError::BadRequest(
                "job is not read-only and approved".into(),
            ));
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
        self.store.insert_pending(job_id, &body).await?;
        Ok(body)
    }

    pub async fn grant(
        &self,
        principal: Principal,
        permission: Permission,
    ) -> Result<(), ApiError> {
        let mut candidate = self.rbac.lock().unwrap().clone();
        candidate.grant(principal.clone(), permission.clone())?;
        self.store
            .insert_grant(&Grant {
                principal,
                permission,
            })
            .await?;
        *self.rbac.lock().unwrap() = candidate;
        Ok(())
    }

    pub async fn get_job(&self, id: &str) -> Result<Option<JobRecord>, ApiError> {
        self.store.get_job(id).await
    }

    /// All jobs for one tenant, oldest first (§12 operator read API).
    pub async fn list_jobs(&self, tenant_id: &str) -> Result<Vec<JobRecord>, ApiError> {
        Ok(self
            .store
            .list_jobs()
            .await?
            .into_iter()
            .filter(|j| j.tenant_id == tenant_id)
            .collect())
    }

    /// `(seed_version, catalog_version)`; `None` when that half is not loaded.
    pub fn vuln_status(&self) -> (Option<u64>, Option<u64>) {
        let seed = self.vuln_seed.read().unwrap().as_ref().map(|s| s.version);
        let catalog = self
            .patch_catalog
            .read()
            .unwrap()
            .as_ref()
            .map(|c| c.version);
        (seed, catalog)
    }

    pub async fn get_job_for_tenant(
        &self,
        id: &str,
        tenant_id: &str,
    ) -> Result<Option<JobRecord>, ApiError> {
        match self.store.get_job(id).await? {
            Some(record) if record.tenant_id == tenant_id => Ok(Some(record)),
            _ => Ok(None),
        }
    }

    pub async fn list_audit(&self, job_id: Option<&str>) -> Result<Vec<AuditEvent>, ApiError> {
        self.store.list_audit(job_id).await
    }

    pub async fn propose(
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
        let tenant_id = req.tenant_id.clone();
        let record = JobRecord {
            id: job_id.clone(),
            tenant_id: tenant_id.clone(),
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
                "{}/jobs/{}?tenant_id={}",
                self.console_base_url.trim_end_matches('/'),
                job_id,
                tenant_id
            ),
            envelope: None,
            approvals: Vec::new(),
        };
        let resp = ProposeResponse {
            job_id: record.id.clone(),
            state: record.state,
            console_url: record.console_url.clone(),
        };
        self.store.insert_job(&record).await?;
        self.audit(now, &record, "proposed", None, Vec::new())
            .await?;
        Ok(resp)
    }

    /// Approve a mutating job (legacy path without WebAuthn assertions).
    /// Returns the JobBody to be signed; caller attaches signature via signer service.
    pub async fn approve(
        &self,
        job_id: &str,
        approver: &Principal,
        env: &str,
        now: i64,
    ) -> Result<JobBody, ApiError> {
        let rec = self.get_job(job_id).await?.ok_or(ApiError::NotFound)?;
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
        self.audit(
            now,
            &rec,
            "approved_legacy",
            None,
            vec![approver.id.clone()],
        )
        .await?;
        Ok(body)
    }

    /// Approve with WebAuthn assertions (Phase 5). Verifies assertions against
    /// the configured ApproverSet, enforces RBAC and separation of duties.
    /// The environment scope comes from the job record — never from the
    /// request — so a caller cannot steer `may_approve`/RBAC into a different
    /// env than the one the job was proposed for.
    pub async fn approve_with_assertions(
        &self,
        job_id: &str,
        now: i64,
        assertions: &[proto::Approval],
    ) -> Result<(JobBody, Vec<proto::Approval>), ApiError> {
        let rec = self.get_job(job_id).await?.ok_or(ApiError::NotFound)?;
        let env = rec.env.as_str();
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
        let body = match self.store.get_pending(job_id).await? {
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
        self.store.insert_pending(job_id, &body).await?;
        let mut verified = Vec::new();
        for a in assertions {
            let approver = set
                .approver(&a.approver_id)
                .ok_or_else(|| ApiError::Approval("approval_invalid".into()))?;
            if !approver.may_approve(rec.action, env) {
                return Err(ApiError::Approval("approval_invalid".into()));
            }
            // `key_id` is not covered by the authenticator signature — it is a
            // routing/audit field. Set it authoritatively from the approver
            // set so the agent's `key_id == approver.key_id` check passes
            // regardless of what the client sent (§9.3).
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
            let mut verified_approval = a.clone();
            verified_approval.key_id = approver.key_id.clone();
            verified.push(verified_approval);
        }
        let threshold = set.threshold_for(env) as usize;
        if verified.len() < threshold {
            return Err(ApiError::Approval("approval_missing".into()));
        }
        self.audit(
            now,
            &rec,
            "approval_verified",
            None,
            verified.iter().map(|a| a.approver_id.clone()).collect(),
        )
        .await?;
        Ok((body, verified))
    }

    pub async fn mark_approved(
        &self,
        job_id: &str,
        envelope: Envelope,
        now: i64,
    ) -> Result<JobRecord, ApiError> {
        self.mark_approved_with_approvals(job_id, envelope, Vec::new(), now)
            .await
    }

    pub async fn mark_approved_with_approvals(
        &self,
        job_id: &str,
        envelope: Envelope,
        approvals: Vec<proto::Approval>,
        now: i64,
    ) -> Result<JobRecord, ApiError> {
        let mut rec = self.get_job(job_id).await?.ok_or(ApiError::NotFound)?;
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
        self.store.update_job(&rec).await?;
        self.audit(
            now,
            &rec,
            "approved",
            None,
            rec.approvals
                .iter()
                .map(|a| a.approver_id.clone())
                .collect(),
        )
        .await?;
        Ok(rec)
    }

    pub async fn mark_read_only_approved(
        &self,
        job_id: &str,
        envelope: Envelope,
        now: i64,
    ) -> Result<JobRecord, ApiError> {
        let mut rec = self.get_job(job_id).await?.ok_or(ApiError::NotFound)?;
        if rec.action.is_mutating() || rec.state != JobState::Approved {
            return Err(ApiError::BadRequest(format!(
                "job is {}",
                rec.state.as_str()
            )));
        }
        rec.envelope = Some(envelope);
        rec.updated_at = now;
        self.store.update_job(&rec).await?;
        self.audit(now, &rec, "approved_read_only", None, Vec::new())
            .await?;
        Ok(rec)
    }

    pub async fn mark_dispatched(&self, job_id: &str, now: i64) -> Result<JobRecord, ApiError> {
        let mut rec = self.get_job(job_id).await?.ok_or(ApiError::NotFound)?;
        if rec.state == JobState::Dispatched {
            return Ok(rec);
        }
        if rec.state != JobState::Approved {
            return Err(ApiError::BadRequest(format!(
                "job is {}",
                rec.state.as_str()
            )));
        }
        let mut job = Job::new(rec.id.clone(), rec.action, rec.created_at);
        job.restore(rec.state, rec.updated_at, Vec::new());
        job.transition(JobState::Dispatched, now, None)?;
        rec.state = job.state();
        rec.updated_at = job.updated_at();
        self.store.update_job(&rec).await?;
        self.audit(now, &rec, "dispatched", None, Vec::new())
            .await?;
        Ok(rec)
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

    async fn audit(
        &self,
        at: i64,
        record: &JobRecord,
        decision: impl Into<String>,
        reason: Option<String>,
        approvers: Vec<String>,
    ) -> Result<(), ApiError> {
        self.store
            .insert_audit(&AuditEvent::new(at, record, decision, reason, approvers))
            .await
    }
}

fn random_hex_128() -> String {
    use rand::Rng;
    let mut buf = [0u8; 16];
    rand::rng().fill_bytes(&mut buf);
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

    #[tokio::test]
    async fn ai_proposes_mutating_job_human_sees_awaiting_approval() {
        let svc = ApiService::new("https://console.local", 1, 1);
        svc.grant(ai(), Permission::Propose(Action::RestartService))
            .await
            .unwrap();
        svc.grant(human(), Permission::approve(Action::RestartService, "prod"))
            .await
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
            .await
            .unwrap();
        assert_eq!(resp.state, JobState::AwaitingApproval);
        let job = svc.get_job(&resp.job_id).await.unwrap().unwrap();
        assert_eq!(job.state, JobState::AwaitingApproval);
        assert!(job.console_url.contains(&resp.job_id));

        let err = svc
            .approve(&resp.job_id, &ai(), "prod", 110)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Rbac(_)));

        let body = svc
            .approve(&resp.job_id, &human(), "prod", 110)
            .await
            .unwrap();
        assert_eq!(body.action, Action::RestartService);
        assert_eq!(body.agent_id, "a1");

        let audit = svc.list_audit(Some(&resp.job_id)).await.unwrap();
        assert!(audit.iter().any(|e| e.decision == "proposed"));
        assert!(audit.iter().any(|e| e.decision == "approved_legacy"));
    }

    #[tokio::test]
    async fn self_approval_denied() {
        let svc = ApiService::new("https://console.local", 1, 1);
        let alice = human();
        svc.grant(alice.clone(), Permission::Propose(Action::RestartService))
            .await
            .unwrap();
        svc.grant(
            alice.clone(),
            Permission::approve(Action::RestartService, "prod"),
        )
        .await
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
            .await
            .unwrap();
        let err = svc
            .approve(&resp.job_id, &alice, "prod", 110)
            .await
            .unwrap_err();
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

    #[tokio::test]
    async fn approve_with_assertions_requires_approver_set() {
        let svc = ApiService::new("https://console.local", 1, 1);
        svc.grant(ai(), Permission::Propose(Action::RestartService))
            .await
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
            .await
            .unwrap();
        let err = svc
            .approve_with_assertions(&resp.job_id, 110, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Approval(m) if m.contains("approver set")));
    }

    #[tokio::test]
    async fn approve_with_assertions_rejects_empty_assertions() {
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
            .await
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
            .await
            .unwrap();
        let err = svc
            .approve_with_assertions(&resp.job_id, 110, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Approval(m) if m == "approval_missing"));
    }

    /// Build a valid EdDSA WebAuthn assertion for `challenge` (32 bytes).
    fn webauthn_assertion(
        key: &crypto::Ed25519SecretKey,
        key_id: &str,
        challenge: &[u8],
        rp_id: &str,
        origin: &str,
    ) -> proto::Approval {
        let mut auth = Vec::new();
        auth.extend_from_slice(&crypto::sha256(rp_id.as_bytes()));
        auth.push(0x05); // UP | UV
        auth.extend_from_slice(&0u32.to_be_bytes());
        let client = serde_json::json!({
            "type": "webauthn.get",
            "challenge": proto::b64url_encode(challenge),
            "origin": origin,
        });
        let client_bytes = serde_json::to_vec(&client).unwrap();
        let mut signed = auth.clone();
        signed.extend_from_slice(&crypto::sha256(&client_bytes));
        let sig = key.sign(&signed);
        proto::Approval {
            approver_id: "alice".into(),
            key_id: key_id.into(),
            authenticator_data: proto::b64url_encode(&auth),
            client_data_json: proto::b64url_encode(&client_bytes),
            signature: proto::b64url_encode(&sig),
        }
    }

    #[tokio::test]
    async fn approve_with_assertions_binds_registered_credential() {
        let mut svc = ApiService::new("https://console.local", 1, 1);
        let approver_key = crypto::Ed25519SecretKey::generate();
        let approver_pub = approver_key.public_key().to_bytes();
        let cred_id = "Y3JlZGVudGlhbC1pZA"; // b64url credential ID
        svc.set_approver_set(trust::ApproverSet {
            version: 1,
            tenant_id: "t1".into(),
            approvers: vec![trust::Approver {
                approver_id: "alice".into(),
                key_id: crypto::key_id(&approver_pub),
                alg: "eddsa".into(),
                public_key: proto::b64_encode(&approver_pub),
                credential_id: Some(cred_id.into()),
                actions: vec![Action::RestartService],
                envs: vec!["*".into()],
                role: "admin".into(),
            }],
            env_thresholds: Default::default(),
            rp_id: "localhost".into(),
            origin: "https://console.local".into(),
        });
        svc.grant(ai(), Permission::Propose(Action::RestartService))
            .await
            .unwrap();
        svc.grant(human(), Permission::approve(Action::RestartService, "prod"))
            .await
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
            .await
            .unwrap();

        // The challenge endpoint pins the registered credential.
        assert_eq!(
            svc.allow_credentials(Action::RestartService, "prod"),
            vec![cred_id.to_string()]
        );
        assert!(svc.allow_credentials(Action::Inventory, "prod").is_empty());

        let (_body, challenge_hex) = svc.prepare_approval(&resp.job_id, 110).await.unwrap();
        let challenge = hex::decode(&challenge_hex).unwrap();

        // The console sends the browser credential ID in `key_id`; the service
        // must normalize it to the approver-set key id the agent verifies.
        let assertion = webauthn_assertion(
            &approver_key,
            cred_id,
            &challenge,
            "localhost",
            "https://console.local",
        );
        let (_body, approvals) = svc
            .approve_with_assertions(&resp.job_id, 120, &[assertion])
            .await
            .unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].key_id, crypto::key_id(&approver_pub));
    }

    #[tokio::test]
    async fn read_only_job_is_approved_immediately() {
        let svc = ApiService::new("https://console.local", 1, 1);
        svc.grant(ai(), Permission::Propose(Action::Inventory))
            .await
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
            .await
            .unwrap();
        assert_eq!(resp.state, JobState::Approved);
    }
}
