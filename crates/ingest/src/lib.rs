//! Agent-facing ingest service logic (§7, §8).
//!
//! This crate contains the transport-independent ingest decisions. The TLS/mTLS
//! listener is a deployment concern; in production it must terminate TLS 1.3 with
//! client auth required (except the dedicated `/enroll` listener) and pass the
//! verified client SAN identity into these handlers.
//!
//! Security rules enforced here:
//! - enrollment tokens are single-use, expiring, hash-compared (§8)
//! - agent_id is derived from the agent key and must match the request (§8.3)
//! - existing agent IDs are never overwritten/re-enrolled silently (§8.7, §17)
//! - identity for mTLS routes comes only from the verified client cert SAN (§7.1)

pub mod server;
pub mod tls;

use pki::{
    parse_agent_san_uri, AgentIdentity, EnrollmentRecord, EnrollmentRequest, EnrollmentStore,
    PkiError,
};
use proto::{AgentJobs, Envelope, JobResultReport};
pub use proto::{EnrollResponse, RenewRequest, RenewResponse};
use std::collections::{BTreeMap, VecDeque};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IngestError {
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("identity mismatch")]
    IdentityMismatch,
    #[error("enrollment error: {0}")]
    Enrollment(#[from] PkiError),
    #[error("bad request: {0}")]
    BadRequest(&'static str),
}

#[derive(Default)]
pub struct IngestService {
    store: EnrollmentStore,
    trust_bundle: String,
    next_serial: u64,
    /// `tls-ca` issuer for `/enroll` + `/agent/renew` (§7.1). `None` fails
    /// closed: enrollment endpoints refuse rather than issue nothing.
    issuer: Option<pki::CaIssuer>,
    /// Trust domain used in issued certs' SPIFFE SANs.
    trust_domain: String,
    /// Dispatched-but-undelivered job envelopes per agent (§11).
    jobs: BTreeMap<String, VecDeque<Envelope>>,
    /// Results posted by agents, keyed by job_id.
    results: BTreeMap<String, JobResultReport>,
    /// Which agent each dispatched job_id was queued for (result binding).
    job_agents: BTreeMap<String, String>,
    /// Lab-only dispatch token guarding `POST /dispatch` on the enroll
    /// listener. `None` disables the endpoint entirely (production: the
    /// control plane pushes over internal mTLS instead).
    dispatch_token: Option<String>,
}

impl IngestService {
    pub fn new(trust_bundle: impl Into<String>) -> Self {
        Self {
            store: EnrollmentStore::default(),
            trust_bundle: trust_bundle.into(),
            next_serial: 1,
            jobs: BTreeMap::new(),
            results: BTreeMap::new(),
            job_agents: BTreeMap::new(),
            dispatch_token: None,
            issuer: None,
            trust_domain: String::new(),
        }
    }

    /// Configure the `tls-ca` used to issue agent client certs (§7.1).
    /// `trust_domain` is the SPIFFE trust domain, e.g. `safe-endpoint.local`.
    pub fn set_ca(
        &mut self,
        ca_cert_pem: &str,
        ca_key_pem: &str,
        trust_domain: &str,
    ) -> Result<(), PkiError> {
        self.issuer = Some(pki::CaIssuer::load(ca_cert_pem, ca_key_pem)?);
        self.trust_domain = trust_domain.to_string();
        Ok(())
    }

    /// Enable the lab-only `POST /dispatch` endpoint. Pass `None` to disable.
    pub fn set_dispatch_token(&mut self, token: Option<String>) {
        self.dispatch_token = token;
    }

    pub fn dispatch_token(&self) -> Option<&str> {
        self.dispatch_token.as_deref()
    }

    /// Queue a signed envelope for an enrolled, unrevoked agent.
    pub fn enqueue_job(&mut self, agent_id: &str, envelope: Envelope) -> Result<(), IngestError> {
        let agent = self
            .store
            .get_agent(agent_id)
            .ok_or(IngestError::BadRequest("unknown agent"))?;
        if agent.revoked {
            return Err(IngestError::BadRequest("agent revoked"));
        }
        if let Ok(body) = envelope.job_body() {
            self.job_agents
                .insert(body.job_id.clone(), agent_id.to_string());
        }
        self.jobs
            .entry(agent_id.to_string())
            .or_default()
            .push_back(envelope);
        Ok(())
    }

    /// Drain the pending queue for `agent_id` (delivery = dequeue).
    pub fn pending_jobs(&mut self, agent_id: &str) -> Vec<Envelope> {
        self.jobs
            .get_mut(agent_id)
            .map(|q| q.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn jobs_response(&mut self, id: &AgentIdentity) -> AgentJobs {
        AgentJobs {
            agent_id: id.agent_id.clone(),
            tenant_id: id.tenant_id.clone(),
            jobs: self.pending_jobs(&id.agent_id),
        }
    }

    /// Record a result posted by an authenticated agent. The agent identity
    /// comes from the verified client-cert SAN, never the body.
    pub fn record_result(
        &mut self,
        agent_id: &str,
        report: JobResultReport,
    ) -> Result<(), IngestError> {
        if report.job_id.is_empty() {
            return Err(IngestError::BadRequest("missing job_id"));
        }
        if let Some(owner) = self.job_agents.get(&report.job_id) {
            if owner != agent_id {
                return Err(IngestError::IdentityMismatch);
            }
        }
        self.results.insert(report.job_id.clone(), report);
        Ok(())
    }

    /// All recorded results (lab/test inspection).
    pub fn results(&self) -> Vec<JobResultReport> {
        self.results.values().cloned().collect()
    }

    /// Results for one job.
    pub fn result_for(&self, job_id: &str) -> Option<&JobResultReport> {
        self.results.get(job_id)
    }

    pub fn insert_token(&mut self, record: pki::EnrollmentTokenRecord) {
        self.store.insert_token(record);
    }

    pub fn insert_agent(&mut self, record: pki::EnrollmentRecord) {
        self.store.insert_agent(record);
    }

    pub fn reset_agent(&mut self, agent_id: &str) -> bool {
        self.store.reset_agent(agent_id)
    }

    fn alloc_serial(&mut self) -> u64 {
        let s = self.next_serial;
        self.next_serial += 1;
        s
    }

    fn issuer(&self) -> Result<&pki::CaIssuer, IngestError> {
        self.issuer
            .as_ref()
            .ok_or(IngestError::BadRequest("issuer not configured"))
    }

    /// `/enroll` is served on a listener without client-cert auth but requires a
    /// valid one-time token. The agent_id must already be derived from the key
    /// in the CSR by the caller; we bind the issued record to that id.
    ///
    /// Order matters: the CSR is parsed+verified and the cert signed *before*
    /// the token is consumed, so a malformed CSR never burns a use. The cert
    /// is only returned if enrollment then succeeds.
    pub fn enroll(
        &mut self,
        req: &EnrollmentRequest,
        now: i64,
    ) -> Result<EnrollResponse, IngestError> {
        if req.agent_id.is_empty() || req.tenant_id.is_empty() || req.csr_pem.is_empty() {
            return Err(IngestError::BadRequest("missing required field"));
        }
        let serial_num = self.alloc_serial();
        let serial_hex = format!("{serial_num:016x}");
        // tenant_id here equals the token's: `store.enroll` rejects mismatches.
        let issued = {
            let issuer = self.issuer()?;
            issuer.issue_agent_cert(
                &req.csr_pem,
                &self.trust_domain,
                &req.tenant_id,
                &req.agent_id,
                serial_num,
                now,
            )?
        };
        let rec = self.store.enroll(req, now, serial_hex)?;
        Ok(EnrollResponse {
            agent_id: rec.agent_id,
            tenant_id: rec.tenant_id,
            env: rec.env,
            cert_serial: rec.cert_serial,
            cert_chain_pem: issued.cert_chain_pem,
            trust_bundle: self.trust_bundle.clone(),
        })
    }

    /// `/agent/renew` requires mTLS. Identity is derived only from the verified
    /// client cert SAN; the new CSR may carry a rotated key.
    pub fn renew(
        &mut self,
        client_san_uri: Option<&str>,
        req: &RenewRequest,
    ) -> Result<RenewResponse, IngestError> {
        let san = client_san_uri.ok_or(IngestError::Unauthenticated)?;
        let id = parse_agent_san_uri(san)?;
        if req.csr_pem.is_empty() {
            return Err(IngestError::BadRequest("missing csr"));
        }
        let agent = self
            .store
            .get_agent(&id.agent_id)
            .ok_or(IngestError::Unauthenticated)?;
        if agent.tenant_id != id.tenant_id || agent.revoked {
            return Err(IngestError::Unauthenticated);
        }
        let serial_num = self.alloc_serial();
        let serial_hex = format!("{serial_num:016x}");
        let issued = {
            let issuer = self.issuer()?;
            issuer.issue_agent_cert(
                &req.csr_pem,
                &self.trust_domain,
                &id.tenant_id,
                &id.agent_id,
                serial_num,
                now_unix(),
            )?
        };
        self.store.set_cert_serial(&id.agent_id, serial_hex.clone());
        Ok(RenewResponse {
            agent_id: id.agent_id,
            tenant_id: id.tenant_id,
            cert_serial: serial_hex,
            cert_chain_pem: issued.cert_chain_pem,
        })
    }

    /// Resolve identity from a verified client SAN. Used by mTLS routes.
    pub fn authenticate_client(
        &self,
        client_san_uri: Option<&str>,
    ) -> Result<AgentIdentity, IngestError> {
        let san = client_san_uri.ok_or(IngestError::Unauthenticated)?;
        let id = parse_agent_san_uri(san)?;
        let agent = self
            .store
            .get_agent(&id.agent_id)
            .ok_or(IngestError::Unauthenticated)?;
        if agent.tenant_id != id.tenant_id || agent.revoked {
            return Err(IngestError::IdentityMismatch);
        }
        Ok(id)
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<&EnrollmentRecord> {
        self.store.get_agent(agent_id)
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pki::{generate_token, EnrollmentTokenRecord};

    fn req(token: &str, agent_id: &str) -> EnrollmentRequest {
        EnrollmentRequest {
            token: token.to_string(),
            agent_id: agent_id.to_string(),
            tenant_id: "t1".to_string(),
            csr_pem: pki::generate_client_csr(agent_id).unwrap().0,
            hostname: "h".to_string(),
            os: "linux".to_string(),
            machine_id_hash: "m".to_string(),
            identity_ed25519: String::new(),
            identity_ml_dsa: String::new(),
        }
    }

    /// Service with a real in-memory tls-ca so enroll/renew can issue certs.
    fn service_with_ca() -> IngestService {
        let mut svc = IngestService::new("trust-bundle");
        let (_ca, cert_pem, key_pem) = pki::CaIssuer::generate_test_ca().unwrap();
        svc.set_ca(&cert_pem, &key_pem, "safe-endpoint.local")
            .unwrap();
        svc
    }

    #[test]
    fn enroll_happy_path_and_single_use() {
        let mut svc = service_with_ca();
        let token = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &token, "t1", "prod", 1, 1000, "admin",
        ));
        let resp = svc.enroll(&req(&token, "A1"), 900).unwrap();
        assert_eq!(resp.agent_id, "A1");
        assert_eq!(resp.env, "prod");
        assert_eq!(resp.trust_bundle, "trust-bundle");
        assert!(resp.cert_chain_pem.contains("BEGIN CERTIFICATE"));
        // Leaf + CA chain.
        assert_eq!(resp.cert_chain_pem.matches("BEGIN CERTIFICATE").count(), 2);

        let err = svc.enroll(&req(&token, "A2"), 900).unwrap_err();
        assert!(matches!(
            err,
            IngestError::Enrollment(PkiError::TokenExhausted | PkiError::TokenInvalid)
        ));
    }

    #[test]
    fn reenroll_existing_agent_refused() {
        let mut svc = service_with_ca();
        let t1 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t1, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t1, "A1"), 900).unwrap();
        let t2 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t2, "t1", "prod", 1, 1000, "admin",
        ));
        let err = svc.enroll(&req(&t2, "A1"), 900).unwrap_err();
        assert!(matches!(
            err,
            IngestError::Enrollment(PkiError::AgentAlreadyEnrolled)
        ));
    }

    #[test]
    fn renew_requires_valid_san_and_existing_agent() {
        let mut svc = service_with_ca();
        let t1 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t1, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t1, "A1"), 900).unwrap();
        let csr = pki::generate_client_csr("A1").unwrap().0;

        let err = svc
            .renew(
                None,
                &RenewRequest {
                    csr_pem: csr.clone(),
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::Unauthenticated);

        let err = svc
            .renew(
                Some("spiffe://safe-endpoint.local/tenant/t1/agent/UNKNOWN"),
                &RenewRequest {
                    csr_pem: csr.clone(),
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::Unauthenticated);

        let ok = svc
            .renew(
                Some("spiffe://safe-endpoint.local/tenant/t1/agent/A1"),
                &RenewRequest { csr_pem: csr },
            )
            .unwrap();
        assert_eq!(ok.agent_id, "A1");
        assert!(ok.cert_chain_pem.contains("BEGIN CERTIFICATE"));
    }

    fn envelope_for(job_id: &str) -> proto::Envelope {
        // Minimal structurally-valid envelope; signature validity is the
        // agent's concern, not the queue's.
        let body = serde_json::json!({
            "job_id": job_id,
            "nonce": "n",
            "tenant_id": "t1",
            "agent_id": "A1",
            "action": "inventory",
            "params": {},
            "issued_at": 1,
            "expires_at": 100,
            "requested_by": {"kind": "system", "id": "s"},
            "on_behalf_of": null,
            "policy_version": 1,
            "trust_version": 1
        });
        proto::Envelope {
            envelope_version: 1,
            payload: proto::b64_encode(&serde_json::to_vec(&body).unwrap()),
            signatures: vec![],
            approvals: vec![],
        }
    }

    fn enrolled_service() -> IngestService {
        let mut svc = service_with_ca();
        let t = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t, "A1"), 900).unwrap();
        svc
    }

    #[test]
    fn job_queue_dispatch_and_result_binding() {
        let mut svc = enrolled_service();
        let env = envelope_for("job-1");
        svc.enqueue_job("A1", env.clone()).unwrap();

        // Unknown agent cannot receive jobs.
        assert!(svc.enqueue_job("NOPE", env.clone()).is_err());

        let pending = svc.pending_jobs("A1");
        assert_eq!(pending.len(), 1);
        // Drained: second poll is empty.
        assert!(svc.pending_jobs("A1").is_empty());

        // Result from the owning agent is accepted.
        svc.record_result(
            "A1",
            JobResultReport {
                job_id: "job-1".into(),
                action: proto::Action::Inventory,
                decision: "succeeded".into(),
                reason: None,
                result_digest: None,
                result: None,
            },
        )
        .unwrap();
        assert_eq!(svc.result_for("job-1").unwrap().decision, "succeeded");

        // A different agent cannot report on A1's job.
        let err = svc
            .record_result(
                "A2",
                JobResultReport {
                    job_id: "job-1".into(),
                    action: proto::Action::Inventory,
                    decision: "succeeded".into(),
                    reason: None,
                    result_digest: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::IdentityMismatch);
    }

    #[test]
    fn revoked_agent_cannot_authenticate() {
        let mut svc = service_with_ca();
        let t1 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t1, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t1, "A1"), 900).unwrap();
        assert!(svc.reset_agent("A1"));
        let err = svc
            .authenticate_client(Some("spiffe://example.com/tenant/t1/agent/A1"))
            .unwrap_err();
        assert_eq!(err, IngestError::IdentityMismatch);
    }
}
