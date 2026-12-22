//! Internal TLS-CA service (§7.1): the only component that holds the CA
//! private key. Ingest validates enrollment tokens, agent identity, and
//! revocation state, then delegates signing here over mTLS. The request
//! carries the CSR plus the tenant/agent binding ingest already verified;
//! this service recomputes the SPIFFE SAN itself and never trusts SANs or
//! extensions requested inside the CSR.

use pki::{CaIssuer, IssuedCert, PkiError};
use serde::{Deserialize, Serialize};

pub mod server;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueRequest {
    pub csr_pem: String,
    pub tenant_id: String,
    pub agent_id: String,
    /// Unique cert serial allocated by the caller (ingest's persisted
    /// counter) — embedded in the issued cert for revocation/audit trace.
    pub serial: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IssueResponse {
    pub cert_chain_pem: String,
}

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("pki: {0}")]
    Pki(#[from] PkiError),
}

pub struct CaService {
    issuer: CaIssuer,
    /// SPIFFE URI SANs permitted to call `/issue` (the ingest service
    /// identity). Empty means issuance is disabled — fail closed.
    client_sans: Vec<String>,
    trust_domain: String,
}

impl CaService {
    pub fn new(
        issuer: CaIssuer,
        client_sans: Vec<String>,
        trust_domain: impl Into<String>,
    ) -> Self {
        Self {
            issuer,
            client_sans,
            trust_domain: trust_domain.into(),
        }
    }

    /// Whether `peer_san` (a verified client-cert SPIFFE URI) may issue.
    pub fn client_authorized(&self, peer_san: Option<&str>) -> bool {
        peer_san.is_some_and(|s| self.client_sans.iter().any(|c| c == s))
    }

    pub fn issue(&self, req: &IssueRequest, now: i64) -> Result<IssueResponse, CaError> {
        if req.csr_pem.is_empty()
            || req.tenant_id.is_empty()
            || req.agent_id.is_empty()
            || req.tenant_id.len() > 128
            || req.agent_id.len() > 128
            || req.csr_pem.len() > 16 * 1024
        {
            return Err(CaError::BadRequest("invalid issue request"));
        }
        let IssuedCert { cert_chain_pem } = self.issuer.issue_agent_cert(
            &req.csr_pem,
            &self.trust_domain,
            &req.tenant_id,
            &req.agent_id,
            req.serial,
            now,
        )?;
        Ok(IssueResponse { cert_chain_pem })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_binds_spiffe_san_and_authorizes_only_configured_san() {
        let (ca, _, _) = CaIssuer::generate_test_ca().unwrap();
        let svc = CaService::new(
            ca,
            vec!["spiffe://example.com/service/ingest".into()],
            "example.com",
        );
        assert!(svc.client_authorized(Some("spiffe://example.com/service/ingest")));
        assert!(!svc.client_authorized(Some("spiffe://example.com/tenant/t/agent/A1")));
        assert!(!svc.client_authorized(None));

        let (csr, _) = pki::generate_client_csr("agent-1").unwrap();
        let resp = svc
            .issue(
                &IssueRequest {
                    csr_pem: csr,
                    tenant_id: "t".into(),
                    agent_id: "A1".into(),
                    serial: 7,
                },
                1_000,
            )
            .unwrap();
        assert!(resp.cert_chain_pem.contains("BEGIN CERTIFICATE"));
        assert!(matches!(
            svc.issue(
                &IssueRequest {
                    csr_pem: String::new(),
                    tenant_id: "t".into(),
                    agent_id: "A1".into(),
                    serial: 8,
                },
                1_000,
            ),
            Err(CaError::BadRequest(_))
        ));
    }
}
