//! Remote TLS-CA client (§7.1): ingest delegates cert signing to the
//! internal `casvc` service over mutual TLS. The CA private key never lives
//! on the internet-facing ingest process; ingest keeps enrollment policy
//! (token validation, identity binding, serial allocation, revocation).
//!
//! enroll/renew are rare control operations, so a blocking reqwest client
//! is used — it runs on its own runtime and is safe to call from the async
//! server workers.

use pki::IssuedCert;
use serde::{Deserialize, Serialize};

use crate::IngestError;

#[derive(Debug, Serialize)]
struct IssueRequest<'a> {
    csr_pem: &'a str,
    tenant_id: &'a str,
    agent_id: &'a str,
    serial: u64,
}

#[derive(Debug, Deserialize)]
struct IssueResponse {
    cert_chain_pem: String,
}

pub struct CaClient {
    issue_url: String,
    client: reqwest::blocking::Client,
}

impl CaClient {
    /// `issue_url` is the casvc base (e.g. `https://ca:9445`); `/issue` is
    /// appended. `ca_pem`/`cert_pem`/`key_pem` configure the mTLS identity —
    /// its SPIFFE SAN must be one of casvc's `--client-san` values.
    pub fn new(
        issue_url: impl Into<String>,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<Self, String> {
        let mut identity_pem = cert_pem.to_vec();
        identity_pem.extend_from_slice(b"\n");
        identity_pem.extend_from_slice(key_pem);
        let client = reqwest::blocking::Client::builder()
            .add_root_certificate(
                reqwest::Certificate::from_pem(ca_pem).map_err(|e| e.to_string())?,
            )
            .identity(reqwest::Identity::from_pem(&identity_pem).map_err(|e| e.to_string())?)
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())?;
        let issue_url = format!("{}/issue", issue_url.into().trim_end_matches('/'));
        Ok(Self { issue_url, client })
    }

    pub fn issue_agent_cert(
        &self,
        csr_pem: &str,
        tenant_id: &str,
        agent_id: &str,
        serial: u64,
    ) -> Result<IssuedCert, IngestError> {
        let resp = self
            .client
            .post(&self.issue_url)
            .json(&IssueRequest {
                csr_pem,
                tenant_id,
                agent_id,
                serial,
            })
            .send()
            .map_err(|e| IngestError::CaUpstream(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().unwrap_or_default();
            // 4xx means casvc rejected the request itself (bad CSR, invalid
            // binding) — that is the caller's error, not an upstream failure.
            return Err(if status.is_client_error() {
                IngestError::CaRejected(format!("casvc {}: {}", status, text))
            } else {
                IngestError::CaUpstream(format!("casvc {}: {}", status, text))
            });
        }
        let out: IssueResponse = resp
            .json()
            .map_err(|e| IngestError::CaUpstream(e.to_string()))?;
        Ok(IssuedCert {
            cert_chain_pem: out.cert_chain_pem,
        })
    }
}
