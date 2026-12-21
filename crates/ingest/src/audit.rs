//! Agent audit-upload verification (§13).
//!
//! Agents append hybrid-signed, hash-chained entries to their local audit log
//! and upload new entries to `POST /agent/audit`. Ingest re-verifies every
//! entry before storing: sequence continuity, `prev_hash` linkage back to the
//! last accepted head (or genesis), `agent_id` binding, and the hybrid
//! signature over `AUDIT_SIGNING_PREFIX || entry_hash`. Editing or deleting an
//! entry breaks verification here exactly as it does in the agent's own
//! chain check.

use crypto::{Ed25519PublicKey, HybridPublicKey, HybridSignature, MlDsa65PublicKey};
use proto::audit::{decode_entry_sigs, AuditEntry, GENESIS_HASH};
use proto::AuditUpload;
use thiserror::Error;

/// Why an audit batch was rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditReject {
    #[error("empty batch")]
    Empty,
    #[error("batch exceeds {0} entries")]
    TooLarge(usize),
    #[error("agent_id mismatch")]
    AgentMismatch,
    #[error("entry {0} has wrong agent_id")]
    EntryAgent(u64),
    #[error("sequence gap at entry {0}: expected {1}")]
    Sequence(u64, u64),
    #[error("chain break at entry {0}")]
    Chain(u64),
    #[error("bad signature encoding at entry {0}")]
    Encoding(u64),
    #[error("bad signature at entry {0}")]
    Signature(u64),
    #[error("audit identity key not bound at enrollment")]
    IdentityNotBound,
    #[error("audit identity key malformed")]
    BadIdentityKey,
}

/// Rebuild the audit-identity public key bound at enrollment (§13). Both
/// halves must be present; a partially-bound identity fails closed.
pub fn identity_key(record: &pki::EnrollmentRecord) -> Result<HybridPublicKey, AuditReject> {
    if record.identity_ed25519.is_empty() || record.identity_ml_dsa.is_empty() {
        return Err(AuditReject::IdentityNotBound);
    }
    let ed_bytes =
        hex::decode(&record.identity_ed25519).map_err(|_| AuditReject::BadIdentityKey)?;
    let ml_bytes = hex::decode(&record.identity_ml_dsa).map_err(|_| AuditReject::BadIdentityKey)?;
    let ed25519 =
        Ed25519PublicKey::from_bytes(&ed_bytes).map_err(|_| AuditReject::BadIdentityKey)?;
    let ml_dsa =
        MlDsa65PublicKey::from_bytes(&ml_bytes).map_err(|_| AuditReject::BadIdentityKey)?;
    Ok(HybridPublicKey { ed25519, ml_dsa })
}

/// Verify one upload batch against the agent's bound identity key.
///
/// `expected_seq`/`expected_prev` describe the head the agent must continue
/// from: the last accepted entry's `seq + 1` and `entry_hash` hex, or `1` and
/// [`GENESIS_HASH`] for a first upload.
pub fn verify_batch(
    upload: &AuditUpload,
    public: &HybridPublicKey,
    expected_seq: u64,
    expected_prev: &str,
) -> Result<(), AuditReject> {
    if upload.entries.is_empty() {
        return Err(AuditReject::Empty);
    }
    if upload.entries.len() > proto::audit::MAX_AUDIT_BATCH {
        return Err(AuditReject::TooLarge(proto::audit::MAX_AUDIT_BATCH));
    }
    let mut prev_hash = expected_prev.to_string();
    for (i, entry) in upload.entries.iter().enumerate() {
        let expected = expected_seq + i as u64;
        if entry.seq != expected {
            return Err(AuditReject::Sequence(entry.seq, expected));
        }
        if entry.prev_hash != prev_hash {
            return Err(AuditReject::Chain(entry.seq));
        }
        if entry.agent_id != upload.agent_id {
            return Err(AuditReject::EntryAgent(entry.seq));
        }
        let sigs = decode_entry_sigs(&entry.sig).map_err(|_| AuditReject::Encoding(entry.seq))?;
        let sigs: Vec<HybridSignature> = sigs
            .into_iter()
            .map(|s| HybridSignature {
                alg: s.alg,
                key_id: s.key_id,
                sig: s.sig,
            })
            .collect();
        public
            .verify_hybrid(&entry.signing_message(), &sigs)
            .map_err(|_| AuditReject::Signature(entry.seq))?;
        prev_hash = hex::encode(entry.entry_hash());
    }
    Ok(())
}

/// Head position an agent's next upload must continue from.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditHead {
    pub seq: u64,
    pub hash: String,
}

impl AuditHead {
    /// Head for an agent with no accepted entries yet.
    pub fn genesis() -> Self {
        Self {
            seq: 0,
            hash: GENESIS_HASH.to_string(),
        }
    }

    /// The `(expected_seq, expected_prev)` arguments for [`verify_batch`].
    pub fn continuation(&self) -> (u64, String) {
        (self.seq + 1, self.hash.clone())
    }
}

/// Update a head after `entries` were accepted; entries must be non-empty and
/// already verified.
pub fn advance_head(head: &mut AuditHead, entries: &[AuditEntry]) {
    if let Some(last) = entries.last() {
        head.seq = last.seq;
        head.hash = hex::encode(last.entry_hash());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::HybridSecretKey;
    use proto::audit::{encode_entry_sigs, EntrySig};

    fn signed_entry(key: &HybridSecretKey, seq: u64, prev: &str, agent: &str) -> AuditEntry {
        let mut e = AuditEntry {
            seq,
            prev_hash: prev.into(),
            time: 1_700_000_000 + seq as i64,
            agent_id: agent.into(),
            job_id: format!("j{seq}"),
            action: "inventory".into(),
            decision: "accepted".into(),
            reason: None,
            requested_by: "ai-1".into(),
            on_behalf_of: None,
            approvers: vec![],
            result_digest: None,
            sig: String::new(),
        };
        let sigs: Vec<EntrySig> = key
            .sign(&e.signing_message())
            .into_iter()
            .map(|s| EntrySig {
                alg: s.alg,
                key_id: s.key_id,
                sig: s.sig,
            })
            .collect();
        e.sig = encode_entry_sigs(&sigs);
        e
    }

    fn upload(agent: &str, entries: Vec<AuditEntry>) -> AuditUpload {
        AuditUpload {
            agent_id: agent.into(),
            entries,
        }
    }

    fn keypair() -> (HybridSecretKey, HybridPublicKey) {
        let secret = HybridSecretKey::generate();
        let public = secret.public_key();
        (secret, public)
    }

    #[test]
    fn accepts_valid_first_and_continuation_batches() {
        let (secret, public) = keypair();
        let e1 = signed_entry(&secret, 1, GENESIS_HASH, "A1");
        let e2 = signed_entry(&secret, 2, &hex::encode(e1.entry_hash()), "A1");

        let up1 = upload("A1", vec![e1.clone()]);
        verify_batch(&up1, &public, 1, GENESIS_HASH).unwrap();

        // Second batch continues from entry 1's hash.
        let e3 = signed_entry(&secret, 3, &hex::encode(e2.entry_hash()), "A1");
        let up2 = upload("A1", vec![e3]);
        verify_batch(&up2, &public, 3, &hex::encode(e2.entry_hash())).unwrap();
    }

    #[test]
    fn edited_entry_breaks_signature() {
        let (secret, public) = keypair();
        let mut e = signed_entry(&secret, 1, GENESIS_HASH, "A1");
        e.decision = "refused".into(); // signed "accepted"
        let up = upload("A1", vec![e]);
        assert_eq!(
            verify_batch(&up, &public, 1, GENESIS_HASH),
            Err(AuditReject::Signature(1))
        );
    }

    #[test]
    fn deleted_entry_breaks_sequence_and_chain() {
        let (secret, public) = keypair();
        let e1 = signed_entry(&secret, 1, GENESIS_HASH, "A1");
        let e2 = signed_entry(&secret, 2, &hex::encode(e1.entry_hash()), "A1");
        let e3 = signed_entry(&secret, 3, &hex::encode(e2.entry_hash()), "A1");

        // Drop e2: e3's seq/prev_hash no longer continue.
        let up = upload("A1", vec![e1.clone(), e3]);
        assert!(matches!(
            verify_batch(&up, &public, 1, GENESIS_HASH),
            Err(AuditReject::Sequence(3, 2))
        ));
    }

    #[test]
    fn truncated_tail_is_rejected_on_next_upload() {
        let (secret, public) = keypair();
        let e1 = signed_entry(&secret, 1, GENESIS_HASH, "A1");
        let e2 = signed_entry(&secret, 2, &hex::encode(e1.entry_hash()), "A1");
        // Only e1 uploaded; a later batch starting at seq 3 is a gap.
        let e3 = signed_entry(&secret, 3, &hex::encode(e2.entry_hash()), "A1");
        let up = upload("A1", vec![e3]);
        assert_eq!(
            verify_batch(&up, &public, 2, &hex::encode(e1.entry_hash())),
            Err(AuditReject::Sequence(3, 2))
        );
    }

    #[test]
    fn agent_mismatch_rejected() {
        let (secret, public) = keypair();
        let e = signed_entry(&secret, 1, GENESIS_HASH, "A2");
        let up = upload("A1", vec![e]);
        assert_eq!(
            verify_batch(&up, &public, 1, GENESIS_HASH),
            Err(AuditReject::EntryAgent(1))
        );
    }

    #[test]
    fn oversized_and_empty_batches_rejected() {
        let (_secret, public) = keypair();
        let empty = upload("A1", vec![]);
        assert_eq!(
            verify_batch(&empty, &public, 1, GENESIS_HASH),
            Err(AuditReject::Empty)
        );
        let big = upload(
            "A1",
            vec![
                AuditEntry {
                    seq: 0,
                    prev_hash: String::new(),
                    time: 0,
                    agent_id: "A1".into(),
                    job_id: String::new(),
                    action: String::new(),
                    decision: String::new(),
                    reason: None,
                    requested_by: String::new(),
                    on_behalf_of: None,
                    approvers: vec![],
                    result_digest: None,
                    sig: String::new(),
                };
                proto::audit::MAX_AUDIT_BATCH + 1
            ],
        );
        assert!(matches!(
            verify_batch(&big, &public, 1, GENESIS_HASH),
            Err(AuditReject::TooLarge(_))
        ));
    }
}
