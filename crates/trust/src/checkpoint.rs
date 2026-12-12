//! Server audit checkpoints (§13).
//!
//! The control plane periodically signs a compact commitment to every agent's
//! audit chain: the tenant id, the last sequence number seen per agent, and a
//! Merkle root over the agent head hashes. Publishing these to an append-only
//! store makes later tampering detectable. Verification is threshold-based under
//! the `audit-checkpoint` role from the current root metadata.

use crate::{MetadataSignature, RoleKeys, Trust, TrustError, ROLE_AUDIT_CHECKPOINT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Domain separation prefix for checkpoint signatures.
pub const CHECKPOINT_SIGNING_PREFIX: &[u8] = b"safe-endpoint/checkpoint/v1\n";

/// Domain separation tag for the Merkle root of an empty audit set.
const MERKLE_EMPTY_TAG: &[u8] = b"safe-endpoint/merkle/empty";

pub(crate) fn checkpoint_message(payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CHECKPOINT_SIGNING_PREFIX.len() + payload.len());
    m.extend_from_slice(CHECKPOINT_SIGNING_PREFIX);
    m.extend_from_slice(payload);
    m
}

/// Compute the Merkle root over 32-byte leaves.
///
/// Pairwise `SHA-256(left || right)`; an unpaired trailing node is promoted to
/// the next level unchanged. An empty set hashes a fixed tag, so "no audit
/// entries" is still a well-defined commitment.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return crypto::sha256(MERKLE_EMPTY_TAG);
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&pair[0]);
                buf[32..].copy_from_slice(&pair[1]);
                next.push(crypto::sha256(&buf));
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// A server-side audit checkpoint (§13).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpoint {
    pub tenant_id: String,
    pub version: u64,
    pub created_at: i64,
    /// Highest verified audit sequence per agent id.
    pub last_seq_per_agent: BTreeMap<String, u64>,
    /// Lowercase hex SHA-256 Merkle root over the committed head hashes.
    pub merkle_root: String,
}

impl AuditCheckpoint {
    /// Build a checkpoint from the last sequence per agent and the set of head
    /// hashes to commit to (typically each agent's latest `entry_hash`).
    pub fn new(
        tenant_id: impl Into<String>,
        version: u64,
        created_at: i64,
        last_seq_per_agent: BTreeMap<String, u64>,
        head_hashes: &[[u8; 32]],
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            version,
            created_at,
            last_seq_per_agent,
            merkle_root: hex::encode(merkle_root(head_hashes)),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TrustError> {
        serde_json::to_vec(self).map_err(|e| TrustError::Malformed(e.to_string()))
    }

    /// Hybrid-sign this checkpoint under the `audit-checkpoint` role.
    pub fn sign(&self, keys: &[crypto::HybridSecretKey]) -> Result<SignedCheckpoint, TrustError> {
        SignedCheckpoint::sign(self, keys)
    }
}

/// A checkpoint plus hybrid signatures over `CHECKPOINT_SIGNING_PREFIX || payload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    pub payload: String,
    pub signatures: Vec<MetadataSignature>,
}

impl SignedCheckpoint {
    pub fn payload_bytes(&self) -> Result<Vec<u8>, TrustError> {
        proto::b64_decode(&self.payload).map_err(|e| TrustError::Base64(e.to_string()))
    }

    pub fn message(&self) -> Result<Vec<u8>, TrustError> {
        Ok(checkpoint_message(&self.payload_bytes()?))
    }

    pub fn sign(
        checkpoint: &AuditCheckpoint,
        keys: &[crypto::HybridSecretKey],
    ) -> Result<Self, TrustError> {
        let payload = checkpoint.canonical_bytes()?;
        let message = checkpoint_message(&payload);
        let mut signatures = Vec::new();
        for key in keys {
            for hs in key.sign(&message) {
                signatures.push(MetadataSignature {
                    role: ROLE_AUDIT_CHECKPOINT.to_string(),
                    alg: hs.alg,
                    key_id: hs.key_id,
                    sig: proto::b64_encode(&hs.sig),
                });
            }
        }
        Ok(Self {
            payload: proto::b64_encode(&payload),
            signatures,
        })
    }

    /// Verify under the supplied role keys, then decode the checkpoint.
    pub fn verify_against(&self, keys: &RoleKeys) -> Result<AuditCheckpoint, TrustError> {
        keys.verify(ROLE_AUDIT_CHECKPOINT, &self.message()?, &self.signatures)?;
        serde_json::from_slice(&self.payload_bytes()?)
            .map_err(|e| TrustError::Malformed(e.to_string()))
    }
}

impl Trust {
    /// Verify a checkpoint against the current `audit-checkpoint` role.
    pub fn verify_checkpoint(
        &self,
        signed: &SignedCheckpoint,
    ) -> Result<AuditCheckpoint, TrustError> {
        signed.verify_against(self.root().role(ROLE_AUDIT_CHECKPOINT)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RoleKey, RootMetadata, SignedMetadata, ROLE_ROOT};
    use std::collections::BTreeMap;

    fn root_with_checkpoint(
        checkpoint_key: &crypto::HybridSecretKey,
        threshold: u32,
    ) -> (Trust, crypto::HybridSecretKey) {
        let root_key = crypto::HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&root_key.public_key()),
        );
        roles.insert(
            ROLE_AUDIT_CHECKPOINT.to_string(),
            RoleKeys {
                threshold,
                keys: vec![RoleKey::from_hybrid(&checkpoint_key.public_key())],
            },
        );
        let root = RootMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            roles,
            tls_spki_pins: vec![],
        };
        let signed = SignedMetadata::sign(&root, ROLE_ROOT, &[root_key]).unwrap();
        (
            Trust::new(&signed, 1_700_000_000).unwrap(),
            checkpoint_key.clone(),
        )
    }

    fn cp(leaves: &[[u8; 32]]) -> AuditCheckpoint {
        AuditCheckpoint::new(
            "tenant-a",
            1,
            1_700_000_000,
            BTreeMap::from([("AGENT".to_string(), 7u64)]),
            leaves,
        )
    }

    #[test]
    fn merkle_root_is_deterministic_and_tamper_evident() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        assert_eq!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c]));
        let mut tampered = c;
        tampered[0] ^= 9;
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, tampered]));
        // Odd promotion still binds every leaf.
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b]));
        // Empty set is a defined commitment.
        assert_eq!(merkle_root(&[]), crypto::sha256(MERKLE_EMPTY_TAG));
    }

    #[test]
    fn checkpoint_sign_and_verify() {
        let key = crypto::HybridSecretKey::generate();
        let (trust, _) = root_with_checkpoint(&key, 1);
        let checkpoint = cp(&[[4u8; 32], [5u8; 32]]);
        let signed = checkpoint.sign(&[key]).unwrap();

        let verified = trust.verify_checkpoint(&signed).unwrap();
        assert_eq!(verified, checkpoint);
    }

    #[test]
    fn tampered_checkpoint_is_rejected() {
        let key = crypto::HybridSecretKey::generate();
        let (trust, _) = root_with_checkpoint(&key, 1);
        let checkpoint = cp(&[[4u8; 32]]);
        let mut signed = checkpoint.sign(&[key]).unwrap();

        let mut decoded = signed.payload_bytes().unwrap();
        decoded.push(b' ');
        signed.payload = proto::b64_encode(&decoded);
        assert!(trust.verify_checkpoint(&signed).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let key = crypto::HybridSecretKey::generate();
        let other = crypto::HybridSecretKey::generate();
        let (trust, _) = root_with_checkpoint(&key, 1);
        let signed = cp(&[[4u8; 32]]).sign(&[other]).unwrap();
        assert!(matches!(
            trust.verify_checkpoint(&signed),
            Err(TrustError::Threshold { .. })
        ));
    }
}
