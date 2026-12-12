//! Agent identity derivation (§8.3).
//!
//! `agent_id = base32(SHA-256(identity_public_key))[..26]`, where the identity
//! public key is the canonical concatenation `ed25519_pub || ml_dsa_pub`. The
//! agent does not choose its id; enrollment derives it from the CSR/key, which
//! makes identity re-claiming impossible (§17 lesson 4).

use crypto::HybridPublicKey;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Canonical identity bytes: `ed25519_pub || ml_dsa_pub`.
pub fn identity_bytes(public: &HybridPublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + public.ml_dsa.to_bytes().len());
    out.extend_from_slice(&public.ed25519.to_bytes());
    out.extend_from_slice(&public.ml_dsa.to_bytes());
    out
}

/// Derive the 26-character agent id from a hybrid identity public key.
pub fn agent_id(public: &HybridPublicKey) -> String {
    let digest = crypto::sha256(&identity_bytes(public));
    base32_encode(&digest)[..26].to_string()
}

/// RFC 4648 base32 (uppercase, no padding).
fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors() {
        // RFC 4648 test vectors (padding stripped).
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn agent_id_is_stable_and_26_chars() {
        let k = crypto::HybridSecretKey::generate();
        let id1 = agent_id(&k.public_key());
        let id2 = agent_id(&k.public_key());
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 26);
        assert!(id1.chars().all(|c| BASE32_ALPHABET.contains(&(c as u8))));
    }

    #[test]
    fn distinct_keys_distinct_ids() {
        let a = crypto::HybridSecretKey::generate();
        let b = crypto::HybridSecretKey::generate();
        assert_ne!(agent_id(&a.public_key()), agent_id(&b.public_key()));
    }
}
