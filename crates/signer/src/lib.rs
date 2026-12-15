//! Job envelope signing service (§4 signer, §9.1).
//!
//! The signer holds the `job-signer` hybrid key and produces [`proto::Envelope`]
//! values. It never decides approvals: approval objects are attached unmodified
//! by the API and independently verified by the agent (§9.3). This crate is I/O
//! free apart from the small test/CLI helpers; production runs it behind
//! internal mTLS with an HSM/KMS-backed key.

pub mod http;

use proto::{b64_encode, ActionParams, Envelope, EnvelopeSignature, JobBody, ROLE_JOB_SIGNER};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("invalid job: {0}")]
    InvalidJob(&'static str),
    #[error("signer has no keys configured")]
    NoKeys,
}

/// Holds one or more hybrid job-signing keys. In a threshold deployment the
/// API may require signatures from several; here each configured key contributes
/// a full Ed25519 + ML-DSA pair.
pub struct JobSigner {
    keys: Vec<crypto::HybridSecretKey>,
}

impl JobSigner {
    pub fn new(keys: Vec<crypto::HybridSecretKey>) -> Self {
        Self { keys }
    }

    pub fn single(key: crypto::HybridSecretKey) -> Self {
        Self { keys: vec![key] }
    }

    pub fn public_keys(&self) -> Vec<crypto::HybridPublicKey> {
        self.keys.iter().map(|k| k.public_key()).collect()
    }

    /// Sign a job body, producing an unsigned-approval envelope.
    pub fn sign(&self, body: &JobBody) -> Result<Envelope, SignerError> {
        self.sign_with_approvals(body, Vec::new())
    }

    /// Sign a job body and attach already-verified WebAuthn approvals unmodified.
    pub fn sign_with_approvals(
        &self,
        body: &JobBody,
        approvals: Vec<proto::Approval>,
    ) -> Result<Envelope, SignerError> {
        if self.keys.is_empty() {
            return Err(SignerError::NoKeys);
        }
        body.validate_structure().map_err(SignerError::InvalidJob)?;
        // Defense in depth: params variant must match the declared action.
        if body.params.action() != body.action {
            return Err(SignerError::InvalidJob("param_invalid"));
        }
        let payload = body.canonical_bytes();
        let message = proto::job_signing_message(&payload);
        let mut signatures = Vec::new();
        for key in &self.keys {
            for hs in key.sign(&message) {
                signatures.push(EnvelopeSignature {
                    role: ROLE_JOB_SIGNER.to_string(),
                    alg: hs.alg,
                    key_id: hs.key_id,
                    sig: b64_encode(&hs.sig),
                });
            }
        }
        Ok(Envelope {
            envelope_version: proto::ENVELOPE_VERSION,
            payload: b64_encode(&payload),
            signatures,
            approvals,
        })
    }

    /// Build a `JobBody` with fresh random 128-bit `job_id`/`nonce`, clamped to a
    /// legal lifetime. This is the server-side constructor, not a client API.
    #[allow(clippy::too_many_arguments)]
    pub fn build_body(
        tenant_id: &str,
        agent_id: &str,
        action: proto::Action,
        params: ActionParams,
        requested_by: proto::Principal,
        on_behalf_of: Option<String>,
        policy_version: u64,
        trust_version: u64,
        issued_at: i64,
        ttl_secs: i64,
    ) -> Result<JobBody, SignerError> {
        if action != params.action() {
            return Err(SignerError::InvalidJob("param_invalid"));
        }
        let ttl = ttl_secs.clamp(1, proto::MAX_JOB_LIFETIME_SECS);
        let body = JobBody {
            job_id: random_hex_128(),
            nonce: random_hex_128(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            action,
            params,
            issued_at,
            expires_at: issued_at + ttl,
            requested_by,
            on_behalf_of,
            policy_version,
            trust_version,
        };
        body.validate_structure().map_err(SignerError::InvalidJob)?;
        Ok(body)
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
    use proto::{Action, DiagnoseParams, Principal, PrincipalKind};

    #[test]
    fn signs_job_with_both_algorithms() {
        let key = crypto::HybridSecretKey::generate();
        let signer = JobSigner::single(key.clone());
        let body = JobSigner::build_body(
            "tenant-a",
            "AGENT",
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
            Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai-1".into(),
            },
            None,
            1,
            1,
            1_700_000_000,
            300,
        )
        .unwrap();
        let env = signer.sign(&body).unwrap();
        assert_eq!(env.signatures.len(), 2);
        let algs: Vec<_> = env.signatures.iter().map(|s| s.alg).collect();
        assert!(algs.contains(&proto::SigAlgorithm::Ed25519));
        assert!(algs.contains(&proto::SigAlgorithm::MlDsa65));

        let msg = env.signing_message().unwrap();
        let hs: Vec<crypto::HybridSignature> = env
            .signatures
            .iter()
            .map(|s| crypto::HybridSignature {
                alg: s.alg,
                key_id: s.key_id.clone(),
                sig: proto::b64_decode(&s.sig).unwrap(),
            })
            .collect();
        key.public_key().verify_hybrid(&msg, &hs).unwrap();
    }

    #[test]
    fn rejects_overlong_lifetime() {
        let key = crypto::HybridSecretKey::generate();
        let signer = JobSigner::single(key);
        let mut body = JobSigner::build_body(
            "t",
            "A",
            Action::DiagnoseHost,
            ActionParams::DiagnoseHost(DiagnoseParams { symptom: None }),
            Principal {
                kind: PrincipalKind::System,
                id: "s".into(),
            },
            None,
            1,
            1,
            1_700_000_000,
            300,
        )
        .unwrap();
        body.expires_at = body.issued_at + 10_000;
        assert!(signer.sign(&body).is_err());
    }
}
