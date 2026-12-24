//! Agent identity derivation (§8.3).
//!
//! `agent_id = base32(SHA-256(identity_public_key))[..26]`, where the identity
//! public key is the canonical concatenation `ed25519_pub || ml_dsa_pub`. The
//! agent does not choose its id; enrollment derives it from the CSR/key, which
//! makes identity re-claiming impossible (§17 lesson 4).

use crypto::HybridPublicKey;

/// Canonical identity bytes: `ed25519_pub || ml_dsa_pub`.
pub fn identity_bytes(public: &HybridPublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + public.ml_dsa.to_bytes().len());
    out.extend_from_slice(&public.ed25519.to_bytes());
    out.extend_from_slice(&public.ml_dsa.to_bytes());
    out
}

/// Derive the 26-character agent id from a hybrid identity public key.
/// Delegates to `crypto::agent_id` — the single implementation shared with
/// ingest's enrollment binding (§8.3).
pub fn agent_id(public: &HybridPublicKey) -> String {
    crypto::agent_id(public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_id_is_stable_and_26_chars() {
        let k = crypto::HybridSecretKey::generate();
        let id1 = agent_id(&k.public_key());
        let id2 = agent_id(&k.public_key());
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 26);
        assert!(id1
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
    }

    #[test]
    fn distinct_keys_distinct_ids() {
        let a = crypto::HybridSecretKey::generate();
        let b = crypto::HybridSecretKey::generate();
        assert_ne!(agent_id(&a.public_key()), agent_id(&b.public_key()));
    }
}
