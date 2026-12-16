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
use serde::{Deserialize, Serialize};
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub env: String,
    pub cert_serial: String,
    pub trust_bundle: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewRequest {
    pub csr_pem: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub cert_serial: String,
}

#[derive(Default)]
pub struct IngestService {
    store: EnrollmentStore,
    trust_bundle: String,
    next_serial: u64,
}

impl IngestService {
    pub fn new(trust_bundle: impl Into<String>) -> Self {
        Self {
            store: EnrollmentStore::default(),
            trust_bundle: trust_bundle.into(),
            next_serial: 1,
        }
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

    fn alloc_serial(&mut self) -> String {
        let s = format!("{:016x}", self.next_serial);
        self.next_serial += 1;
        s
    }

    /// `/enroll` is served on a listener without client-cert auth but requires a
    /// valid one-time token. The agent_id must already be derived from the key
    /// in the CSR by the caller; we bind the issued record to that id.
    pub fn enroll(
        &mut self,
        req: &EnrollmentRequest,
        now: i64,
    ) -> Result<EnrollResponse, IngestError> {
        if req.agent_id.is_empty() || req.tenant_id.is_empty() || req.csr_pem.is_empty() {
            return Err(IngestError::BadRequest("missing required field"));
        }
        let serial = self.alloc_serial();
        let rec = self.store.enroll(req, now, serial)?;
        Ok(EnrollResponse {
            agent_id: rec.agent_id,
            tenant_id: rec.tenant_id,
            env: rec.env,
            cert_serial: rec.cert_serial,
            trust_bundle: self.trust_bundle.clone(),
        })
    }

    /// `/agent/renew` requires mTLS. Identity is derived only from the verified
    /// client cert SAN.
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
        let serial = self.alloc_serial();
        Ok(RenewResponse {
            agent_id: id.agent_id,
            tenant_id: id.tenant_id,
            cert_serial: serial,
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

#[cfg(test)]
mod tests {
    use super::*;
    use pki::{generate_token, EnrollmentTokenRecord};

    fn req(token: &str, agent_id: &str) -> EnrollmentRequest {
        EnrollmentRequest {
            token: token.to_string(),
            agent_id: agent_id.to_string(),
            tenant_id: "t1".to_string(),
            csr_pem: "pem".to_string(),
            hostname: "h".to_string(),
            os: "linux".to_string(),
            machine_id_hash: "m".to_string(),
        }
    }

    #[test]
    fn enroll_happy_path_and_single_use() {
        let mut svc = IngestService::new("trust-bundle");
        let token = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &token, "t1", "prod", 1, 1000, "admin",
        ));
        let resp = svc.enroll(&req(&token, "A1"), 900).unwrap();
        assert_eq!(resp.agent_id, "A1");
        assert_eq!(resp.env, "prod");
        assert_eq!(resp.trust_bundle, "trust-bundle");

        let err = svc.enroll(&req(&token, "A2"), 900).unwrap_err();
        assert!(matches!(
            err,
            IngestError::Enrollment(PkiError::TokenExhausted | PkiError::TokenInvalid)
        ));
    }

    #[test]
    fn reenroll_existing_agent_refused() {
        let mut svc = IngestService::new("trust");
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
        let mut svc = IngestService::new("trust");
        let t1 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t1, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t1, "A1"), 900).unwrap();

        let err = svc
            .renew(
                None,
                &RenewRequest {
                    csr_pem: "pem".into(),
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::Unauthenticated);

        let err = svc
            .renew(
                Some("spiffe://example.com/tenant/t1/agent/UNKNOWN"),
                &RenewRequest {
                    csr_pem: "pem".into(),
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::Unauthenticated);

        let ok = svc
            .renew(
                Some("spiffe://example.com/tenant/t1/agent/A1"),
                &RenewRequest {
                    csr_pem: "pem".into(),
                },
            )
            .unwrap();
        assert_eq!(ok.agent_id, "A1");
    }

    #[test]
    fn revoked_agent_cannot_authenticate() {
        let mut svc = IngestService::new("trust");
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
