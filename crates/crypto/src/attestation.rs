//! WebAuthn attestation-object parsing for approver registration (§12.5).
//!
//! Extracts the credential public key an authenticator returns from
//! `navigator.credentials.create()`. This parses structure only — it does
//! **not** verify attestation signatures or certificate chains. Production
//! deployments that require proven authenticator provenance must add packed/
//! self attestation verification before trusting the key (the signed
//! approver-set is the trust boundary either way: an admin reviews and signs
//! the resulting approver record offline).

use crate::CryptoError;
use ciborium::value::Value;
use hex::encode as hex_encode;

/// A credential public key extracted from an attestation object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedCredential {
    /// `credentialId` from `attestedCredentialData` (raw bytes).
    pub credential_id: Vec<u8>,
    /// COSE algorithm mapped to the approver-set `alg` string: `es256` or
    /// `eddsa`.
    pub alg: String,
    /// Public key bytes in approver-set form: SEC1 uncompressed point for
    /// ES256, raw 32-byte key for EdDSA.
    pub public_key: Vec<u8>,
    /// `authenticatorData.rpIdHash` (first 32 bytes) as hex, for the admin to
    /// confirm it matches the configured RP ID.
    pub rp_id_hash_hex: String,
}

fn err(msg: &'static str) -> CryptoError {
    CryptoError::WebAuthn(msg)
}

fn cbor_value(bytes: &[u8]) -> Result<Value, CryptoError> {
    ciborium::de::from_reader(bytes).map_err(|_| err("attestation CBOR malformed"))
}

fn map_get<'a>(map: &'a [(Value, Value)], key: &Value) -> Option<&'a Value> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn int_key(n: i64) -> Value {
    Value::Integer(ciborium::value::Integer::from(n))
}

fn as_int(v: &Value) -> Option<i128> {
    match v {
        Value::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

fn as_bytes(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

fn as_map(v: &Value) -> Option<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Some(m.as_slice()),
        _ => None,
    }
}

/// Parse an `attestationObject` (CBOR) as returned by
/// `AuthenticatorAttestationResponse.attestationObject`.
pub fn parse_attestation_object(bytes: &[u8]) -> Result<AttestedCredential, CryptoError> {
    let obj = cbor_value(bytes)?;
    let top = as_map(&obj).ok_or(err("attestationObject is not a map"))?;
    let auth_data = map_get(top, &Value::Text("authData".into()))
        .and_then(as_bytes)
        .ok_or(err("attestationObject missing authData"))?;

    // authData: rpIdHash(32) || flags(1) || signCount(4) || attestedCredentialData
    if auth_data.len() < 37 {
        return Err(err("authenticatorData too short"));
    }
    let flags = auth_data[32];
    if flags & 0x40 == 0 {
        return Err(err("authenticatorData has no attested credential data"));
    }
    let rp_id_hash = &auth_data[0..32];
    let mut rest = &auth_data[37..];
    // aaguid(16) || credentialIdLength(2 BE) || credentialId || COSE key
    if rest.len() < 18 {
        return Err(err("attestedCredentialData truncated"));
    }
    rest = &rest[16..];
    let cred_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    rest = &rest[2..];
    if rest.len() < cred_len + 1 {
        return Err(err("credentialId/public key truncated"));
    }
    let credential_id = rest[..cred_len].to_vec();
    let cose_bytes = &rest[cred_len..];

    // The COSE key may be followed by extensions; parse just the key map.
    let cose = cbor_value(cose_bytes)?;
    let cose_map = as_map(&cose).ok_or(err("credentialPublicKey is not a COSE map"))?;
    let (alg, public_key) = cose_to_approver_key(cose_map)?;

    Ok(AttestedCredential {
        credential_id,
        alg,
        public_key,
        rp_id_hash_hex: hex_encode(rp_id_hash),
    })
}

/// Convert a COSE_Key map to `(alg, public_key_bytes)` in approver-set form.
/// Supports ES256 (COSE alg -7, EC2/P-256) and EdDSA (COSE alg -8, OKP/Ed25519).
fn cose_to_approver_key(map: &[(Value, Value)]) -> Result<(String, Vec<u8>), CryptoError> {
    let kty = map_get(map, &int_key(1)).and_then(as_int);
    let alg = map_get(map, &int_key(3)).and_then(as_int);
    let crv = map_get(map, &int_key(-1)).and_then(as_int);
    match (kty, alg, crv) {
        // EC2 / P-256 / ES256 -> SEC1 uncompressed point 0x04 || x || y
        (Some(2), Some(-7), Some(1)) => {
            let x = map_get(map, &int_key(-2))
                .and_then(as_bytes)
                .ok_or(err("COSE key missing x"))?;
            let y = map_get(map, &int_key(-3))
                .and_then(as_bytes)
                .ok_or(err("COSE key missing y"))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(err("ES256 coordinate wrong length"));
            }
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(x);
            point.extend_from_slice(y);
            Ok(("es256".into(), point))
        }
        // OKP / Ed25519 / EdDSA -> raw 32-byte key
        (Some(1), Some(-8), Some(6)) => {
            let key = map_get(map, &int_key(-2))
                .and_then(as_bytes)
                .ok_or(err("COSE key missing key"))?;
            if key.len() != 32 {
                return Err(err("Ed25519 key wrong length"));
            }
            Ok(("eddsa".into(), key.to_vec()))
        }
        _ => Err(err("unsupported COSE key type/alg/crv")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Integer;

    fn int(n: i128) -> Value {
        Value::Integer(Integer::try_from(n).unwrap())
    }
    fn bytes(b: &[u8]) -> Value {
        Value::Bytes(b.to_vec())
    }
    fn map(entries: Vec<(Value, Value)>) -> Value {
        Value::Map(entries)
    }
    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn cose_es256(x: &[u8; 32], y: &[u8; 32]) -> Value {
        map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), bytes(x)),
            (int(-3), bytes(y)),
        ])
    }

    fn cose_eddsa(key: &[u8; 32]) -> Value {
        map(vec![
            (int(1), int(1)),
            (int(3), int(-8)),
            (int(-1), int(6)),
            (int(-2), bytes(key)),
        ])
    }

    fn auth_data(cose: &Value, cred_id: &[u8]) -> Vec<u8> {
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(cose, &mut cose_bytes).unwrap();
        let mut auth = vec![0x11u8; 32]; // rpIdHash
        auth.push(0x45); // UP | UV | AT
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&[0u8; 16]); // aaguid
        auth.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(cred_id);
        auth.extend_from_slice(&cose_bytes);
        auth
    }

    fn attestation_object(auth: &[u8]) -> Vec<u8> {
        let obj = map(vec![
            (text("fmt"), text("none")),
            (text("attStmt"), map(vec![])),
            (text("authData"), bytes(auth)),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&obj, &mut out).unwrap();
        out
    }

    #[test]
    fn parses_es256_attestation() {
        let x = [0xabu8; 32];
        let y = [0xcdu8; 32];
        let cred = b"credential-id-123";
        let obj = attestation_object(&auth_data(&cose_es256(&x, &y), cred));
        let got = parse_attestation_object(&obj).unwrap();
        assert_eq!(got.credential_id, cred);
        assert_eq!(got.alg, "es256");
        assert_eq!(got.public_key.len(), 65);
        assert_eq!(&got.public_key[..33], &[&[0x04], &x[..]].concat()[..]);
        assert_eq!(got.rp_id_hash_hex, hex_encode([0x11u8; 32]));
    }

    #[test]
    fn parses_eddsa_attestation() {
        let key = [0x55u8; 32];
        let cred = b"ed-cred";
        let obj = attestation_object(&auth_data(&cose_eddsa(&key), cred));
        let got = parse_attestation_object(&obj).unwrap();
        assert_eq!(got.alg, "eddsa");
        assert_eq!(got.public_key, key.to_vec());
    }

    #[test]
    fn rejects_garbage_and_missing_at_flag() {
        assert!(parse_attestation_object(b"not cbor").is_err());
        // authData without the AT flag.
        let mut auth = vec![0u8; 37];
        auth[32] = 0x01; // UP only, no AT
        let obj = attestation_object(&auth);
        assert!(parse_attestation_object(&obj).is_err());
        // Unsupported COSE alg.
        let bad_cose = map(vec![
            (int(1), int(2)),
            (int(3), int(-35)), // ES384
            (int(-1), int(1)),
            (int(-2), bytes(&[0u8; 32])),
            (int(-3), bytes(&[0u8; 32])),
        ]);
        let obj = attestation_object(&auth_data(&bad_cose, b"c"));
        assert!(parse_attestation_object(&obj).is_err());
    }
}
