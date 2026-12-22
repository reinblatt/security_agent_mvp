//! Server audit checkpoints (§13): ingest periodically commits each tenant's
//! audit-chain heads — last verified sequence per agent plus a Merkle root
//! over the head hashes — signs them via the internal `ckptsvc` over mTLS,
//! which appends the `SignedCheckpoint` to an append-only publish store.
//!
//! Like `ca_client`, this is a blocking reqwest client: checkpointing is a
//! rare control operation and runs on the daemon's own tick, never in the
//! request path.

use trust::AuditCheckpoint;

use crate::IngestError;

/// POST `{url}/checkpoint` with the checkpoint payload; 2xx or 409 (version
/// already published — e.g. a retry after a lost response) both mean the
/// commitment is durably stored.
#[derive(Clone)]
pub struct CheckpointClient {
    url: String,
    client: reqwest::blocking::Client,
}

impl CheckpointClient {
    /// `url` is the ckptsvc base (e.g. `https://ckpt:9446`); `/checkpoint` is
    /// appended. `ca_pem`/`cert_pem`/`key_pem` configure the mTLS identity —
    /// its SPIFFE SAN must be one of ckptsvc's `--client-san` values.
    pub fn new(
        url: impl Into<String>,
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
        Ok(Self {
            url: format!("{}/checkpoint", url.into().trim_end_matches('/')),
            client,
        })
    }

    /// Returns true when the checkpoint is durably published (fresh sign or
    /// already-present version).
    pub fn post(&self, checkpoint: &AuditCheckpoint) -> Result<bool, IngestError> {
        let resp = self
            .client
            .post(&self.url)
            .json(checkpoint)
            .send()
            .map_err(|e| IngestError::CkptUpstream(e.to_string()))?;
        let status = resp.status();
        if status.is_success() || status.as_u16() == 409 {
            return Ok(true);
        }
        let text = resp.text().unwrap_or_default();
        Err(if status.is_client_error() {
            IngestError::CkptRejected(format!("ckptsvc {status}: {text}"))
        } else {
            IngestError::CkptUpstream(format!("ckptsvc {status}: {text}"))
        })
    }
}

