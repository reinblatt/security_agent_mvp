//! Agent audit-log wire types (§13).
//!
//! These types are shared between the agent (which appends and signs entries)
//! and ingest (which verifies the chain and stores entries). The signature
//! payload is algorithm-agnostic here: [`EntrySig`] carries raw signature
//! bytes, and each side maps it to its own crypto representation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{b64_decode, b64_encode, SigAlgorithm};

/// Domain separation prefix for audit-entry signatures (§13).
pub const AUDIT_SIGNING_PREFIX: &[u8] = b"safe-endpoint/audit/v1\n";

/// `prev_hash` of the first entry in a chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum entries accepted in one `POST /agent/audit` upload.
pub const MAX_AUDIT_BATCH: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub time: i64,
    pub agent_id: String,
    pub job_id: String,
    pub action: String,
    pub decision: String,
    #[serde(default)]
    pub reason: Option<String>,
    pub requested_by: String,
    #[serde(default)]
    pub on_behalf_of: Option<String>,
    #[serde(default)]
    pub approvers: Vec<String>,
    #[serde(default)]
    pub result_digest: Option<String>,
    /// base64 of a JSON array of `{alg,key_id,sig}` hybrid signatures.
    pub sig: String,
}

/// Canonical fields that are hashed (everything except `sig`), in fixed order.
#[derive(Serialize)]
struct AuditCore<'a> {
    seq: u64,
    prev_hash: &'a str,
    time: i64,
    agent_id: &'a str,
    job_id: &'a str,
    action: &'a str,
    decision: &'a str,
    reason: &'a Option<String>,
    requested_by: &'a str,
    on_behalf_of: &'a Option<String>,
    approvers: &'a Vec<String>,
    result_digest: &'a Option<String>,
}

impl AuditEntry {
    fn core(&self) -> AuditCore<'_> {
        AuditCore {
            seq: self.seq,
            prev_hash: &self.prev_hash,
            time: self.time,
            agent_id: &self.agent_id,
            job_id: &self.job_id,
            action: &self.action,
            decision: &self.decision,
            reason: &self.reason,
            requested_by: &self.requested_by,
            on_behalf_of: &self.on_behalf_of,
            approvers: &self.approvers,
            result_digest: &self.result_digest,
        }
    }

    /// SHA-256 of the canonical entry fields (everything except `sig`).
    pub fn entry_hash(&self) -> [u8; 32] {
        let bytes =
            serde_json::to_vec(&self.core()).expect("audit core serialization is infallible");
        let mut h = Sha256::new();
        h.update(&bytes);
        h.finalize().into()
    }

    /// The exact message the agent identity key signs for this entry.
    pub fn signing_message(&self) -> Vec<u8> {
        let hash = self.entry_hash();
        let mut m = Vec::with_capacity(AUDIT_SIGNING_PREFIX.len() + 32);
        m.extend_from_slice(AUDIT_SIGNING_PREFIX);
        m.extend_from_slice(&hash);
        m
    }
}

/// One decoded signature inside an [`AuditEntry::sig`] payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntrySig {
    pub alg: SigAlgorithm,
    pub key_id: String,
    pub sig: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireSig {
    alg: SigAlgorithm,
    key_id: String,
    sig: String,
}

/// Encode hybrid signatures as the base64 JSON array stored in `AuditEntry.sig`.
pub fn encode_entry_sigs(sigs: &[EntrySig]) -> String {
    let wire: Vec<WireSig> = sigs
        .iter()
        .map(|s| WireSig {
            alg: s.alg,
            key_id: s.key_id.clone(),
            sig: b64_encode(&s.sig),
        })
        .collect();
    let bytes = serde_json::to_vec(&wire).expect("wire sig serialization is infallible");
    b64_encode(&bytes)
}

/// Decode an [`AuditEntry::sig`] payload back into raw signatures.
pub fn decode_entry_sigs(encoded: &str) -> Result<Vec<EntrySig>, &'static str> {
    let bytes = b64_decode(encoded).map_err(|_| "base64")?;
    let wire: Vec<WireSig> = serde_json::from_slice(&bytes).map_err(|_| "json")?;
    let mut out = Vec::with_capacity(wire.len());
    for w in wire {
        let sig = b64_decode(&w.sig).map_err(|_| "base64")?;
        out.push(EntrySig {
            alg: w.alg,
            key_id: w.key_id,
            sig,
        });
    }
    Ok(out)
}

/// `POST /agent/audit` body: a batch of new chain entries from one agent.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditUpload {
    pub agent_id: String,
    pub entries: Vec<AuditEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64, prev: &str) -> AuditEntry {
        AuditEntry {
            seq,
            prev_hash: prev.into(),
            time: 1_700_000_000,
            agent_id: "A1".into(),
            job_id: "j1".into(),
            action: "inventory".into(),
            decision: "accepted".into(),
            reason: None,
            requested_by: "ai-1".into(),
            on_behalf_of: None,
            approvers: vec![],
            result_digest: None,
            sig: String::new(),
        }
    }

    #[test]
    fn entry_hash_ignores_sig_and_links() {
        let mut a = entry(1, GENESIS_HASH);
        let h1 = a.entry_hash();
        a.sig = "changed".into();
        assert_eq!(a.entry_hash(), h1, "sig must not affect entry_hash");
        a.prev_hash = "ff".repeat(32);
        assert_ne!(a.entry_hash(), h1, "prev_hash must affect entry_hash");
    }

    #[test]
    fn sig_codec_roundtrip() {
        let sigs = vec![
            EntrySig {
                alg: SigAlgorithm::Ed25519,
                key_id: "k1".into(),
                sig: vec![1, 2, 3],
            },
            EntrySig {
                alg: SigAlgorithm::MlDsa65,
                key_id: "k2".into(),
                sig: vec![4, 5],
            },
        ];
        let enc = encode_entry_sigs(&sigs);
        assert_eq!(decode_entry_sigs(&enc).unwrap(), sigs);
        assert!(decode_entry_sigs("!!!").is_err());
    }
}
