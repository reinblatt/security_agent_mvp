//! Wire types for envelope, JobBody, and signature verification (no I/O).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use std::time::SystemTime;

/// Envelope: signed base64 envelope over canonical JobBody bytes.
/// 
/// IMPORTANT: We sign EXACT BYTES and ship as base64. We do NOT re-serialize JSON.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(rename = "envelope_version")]
    pub envelope_version: u32,
    /// Base64-encoded canonical JobBody bytes (serialized with serde_json)
    pub payload: String,
    pub signatures: Vec<Signature>,
    pub approvals: Vec<Approval>,
}

/// Signature in envelope
#[derive(Debug, Serialize, Deserialize)]
pub struct Signature {
    #[serde(rename = "role")]
    pub role: String,
    #[serde(rename = "alg")]
    pub alg: String,
    #[serde(rename = "key_id")]
    pub key_id: String,
    #[serde(rename = "sig")]
    pub sig: String,
}

/// Approval in envelope (WebAuthn assertion)
#[derive(Debug, Serialize, Deserialize)]
pub struct Approval {
    #[serde(rename = "approver_id")]
    pub approver_id: String,
    #[serde(rename = "key_id")]
    pub key_id: String,
    #[serde(rename = "authenticator_data")]
    pub authenticator_data: String,
    #[serde(rename = "client_data_json")]
    pub client_data_json: String,
    #[serde(rename = "signature")]
    pub signature: String,
}

/// Message format for signing (exact bytes)
const MESSAGE_FORMAT: &str = "safe-endpoint/job/v1\n";

/// JobBody: typed action parameters with NO floats (integers only)
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(untagged)]
pub enum JobBody {
    DiagnoseHost(DiagnoseHost),
    PatchHost(PatchHost),
    RestartService(RestartService),
    FetchFile(FetchFile),
}

/// Diagnose action params (no mutations)
#[derive(Debug, Serialize, Deserialize)]
pub struct DiagnoseHost {
    #[serde(rename = "symptom", default)]
    pub symptom: Option<String>,
}

/// Patch host action params
#[derive(Debug, Serialize, Deserialize)]
pub struct PatchHost {
    #[serde(rename = "scope")]
    pub scope: String,
    #[serde(rename = "window")]
    pub window: i64, // unix seconds, integers only
}

/// Restart service action params
#[derive(Debug, Serialize, Deserialize)]
pub struct RestartService {
    #[serde(rename = "name")]
    pub name: String,
}

/// Fetch file action params (typed per §10)
#[derive(Debug, Serialize, Deserialize)]
pub struct FetchFile {
    #[serde(rename = "path")]
    pub path: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::ser::Error as SerdeError;

    impl Envelope {
        /// Verify that envelope signatures are valid.
        pub fn verify_signatures(&self) -> Result<(), SignatureVerifyError> {
            Ok(()) // Stub - actual impl in crypto crate
        }
    }

    impl JobBody {
        /// Verify action ID is not a reserved string.
        pub fn validate_action_id(&self, action: &str) -> Result<(), ActionIdError> {
            // Reserved names like "test" should be rejected
            if action.to_lowercase() == "test" {
                return Err(ActionIdError::Reserved);
            }
            Ok(())
        }
    }

    #[derive(Error, Debug)]
    pub enum SignatureVerifyError {
        #[error("invalid signature")]
        InvalidSignature,
        #[error("unknown key")]
        UnknownKey,
    }

    #[derive(Error, Debug)]
    pub enum ActionIdError {
        #[error("reserved action ID")]
        Reserved,
        #[error("invalid JSON parsing")]
        InvalidJson,
    }

    #[test]
    fn test_action_id_restriction() {
        let job = JobBody::DiagnoseHost(DiagnoseHost { symptom: None });
        assert!(job.validate_action_id("patch").is_ok());
        // Reserved "test" should fail - this enforces §17 lesson: no default keys
        assert!(job.validate_action_id("test").is_err());
    }

    #[test]
    fn test_env_version() {
        let env = Envelope {
            envelope_version: 1,
            payload: String::new(),
            signatures: Vec::new(),
            approvals: Vec::new(),
        };
        assert_eq!(env.envelope_version, 1);
    }
}
