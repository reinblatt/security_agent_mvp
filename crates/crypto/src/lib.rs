//! Cryptographic primitives for the Safe Endpoint Agent.
//!
//! This crate owns **all** signature and key handling. It contains no network
//! or filesystem logic beyond the small [`FileKeyStore`] helper. Everything the
//! agent and servers trust to decide "was this signed by the right key?" lives
//! here so it can be audited in one place (REBUILD_SPEC §5).
//!
//! v1 signing is hybrid **Ed25519 + ML-DSA-65**; both must verify (§6.1).

pub mod attestation;
#[cfg(all(feature = "tpm-keystore", target_os = "linux"))]
pub mod tpm;

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as EdSigner, SigningKey as Ed25519SigningKey,
    Verifier as EdVerifier, VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    Generate as MlGenerate, Keypair as MlKeypair, SignatureEncoding as MlSignatureEncoding,
    Signer as MlSigner, Verifier as MlVerifier,
};
use ml_dsa::{
    MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use proto::SigAlgorithm;
use sha2::{Digest, Sha256};
#[cfg(any(test, feature = "lab-keystore"))]
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Errors from cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid secret key: {0}")]
    InvalidSecretKey(String),
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("signature verification failed for {0}")]
    VerificationFailed(&'static str),
    #[error("required algorithm {0} missing from signature set")]
    MissingAlgorithm(&'static str),
    #[error("duplicate algorithm {0} in signature set")]
    DuplicateAlgorithm(&'static str),
    #[error("webauthn assertion invalid: {0}")]
    WebAuthn(&'static str),
    #[error("keystore error: {0}")]
    Keystore(String),
}

pub use attestation::{parse_attestation_object, AttestedCredential};

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// `key_id = hex(SHA-256(public_key))[..16]` per algorithm (§6.3).
pub fn key_id(public_key_bytes: &[u8]) -> String {
    hex::encode(&sha256(public_key_bytes)[..8])
}

// ---------------------------------------------------------------------------
// Ed25519 (§6.1)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Ed25519SecretKey(Ed25519SigningKey);

#[derive(Clone, PartialEq, Eq)]
pub struct Ed25519PublicKey(Ed25519VerifyingKey);

impl Ed25519SecretKey {
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        Self(Ed25519SigningKey::generate(&mut rng))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(Ed25519SigningKey::from_bytes(seed))
    }

    pub fn to_seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey(self.0.verifying_key())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        EdSigner::sign(&self.0, message).to_bytes()
    }
}

impl Ed25519PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey("ed25519 must be 32 bytes".into()))?;
        let vk = Ed25519VerifyingKey::from_bytes(&arr)
            .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
        Ok(Self(vk))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn key_id(&self) -> String {
        key_id(&self.to_bytes())
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let sig = Ed25519Signature::from_slice(signature)
            .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
        EdVerifier::verify(&self.0, message, &sig)
            .map_err(|_| CryptoError::VerificationFailed("ed25519"))
    }
}

// ---------------------------------------------------------------------------
// ML-DSA-65 (§6.1)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct MlDsa65SecretKey(MlDsaSigningKey<MlDsa65>);

#[derive(Clone, PartialEq)]
pub struct MlDsa65PublicKey(MlDsaVerifyingKey<MlDsa65>);

impl MlDsa65SecretKey {
    pub fn generate() -> Self {
        Self(MlDsaSigningKey::<MlDsa65>::generate())
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let s =
            ml_dsa::Seed::try_from(seed.as_slice()).expect("32-byte seed always fits ML-DSA Seed");
        Self(MlDsaSigningKey::from_seed(&s))
    }

    pub fn to_seed(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.0.to_seed().as_ref());
        out
    }

    pub fn public_key(&self) -> MlDsa65PublicKey {
        MlDsa65PublicKey(MlKeypair::verifying_key(&self.0))
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let sig = MlSigner::sign(&self.0, message);
        let encoded = MlSignatureEncoding::to_bytes(&sig);
        let bytes: &[u8] = encoded.as_ref();
        bytes.to_vec()
    }
}

impl MlDsa65PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(bytes).map_err(|_| {
            CryptoError::InvalidPublicKey(format!(
                "ml-dsa-65 public key must be {} bytes, got {}",
                ml_dsa::EncodedVerifyingKey::<MlDsa65>::default().len(),
                bytes.len()
            ))
        })?;
        Ok(Self(MlDsaVerifyingKey::decode(&enc)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let encoded = self.0.encode();
        let bytes: &[u8] = encoded.as_ref();
        bytes.to_vec()
    }

    pub fn key_id(&self) -> String {
        key_id(&self.to_bytes())
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let enc = ml_dsa::EncodedSignature::<MlDsa65>::try_from(signature)
            .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
        let sig =
            MlDsaSignature::<MlDsa65>::decode(&enc).ok_or(CryptoError::InvalidSignatureEncoding)?;
        MlVerifier::verify(&self.0, message, &sig)
            .map_err(|_| CryptoError::VerificationFailed("ml-dsa-65"))
    }
}

// ---------------------------------------------------------------------------
// Hybrid key pair (§6.1): Ed25519 + ML-DSA-65, both mandatory
// ---------------------------------------------------------------------------

/// A hybrid signature produced by [`HybridSecretKey::sign`].
#[derive(Clone, Debug)]
pub struct HybridSignature {
    pub alg: SigAlgorithm,
    pub key_id: String,
    pub sig: Vec<u8>,
}

#[derive(Clone)]
pub struct HybridSecretKey {
    pub ed25519: Ed25519SecretKey,
    pub ml_dsa: MlDsa65SecretKey,
}

#[derive(Clone, PartialEq)]
pub struct HybridPublicKey {
    pub ed25519: Ed25519PublicKey,
    pub ml_dsa: MlDsa65PublicKey,
}

impl HybridSecretKey {
    pub fn generate() -> Self {
        Self {
            ed25519: Ed25519SecretKey::generate(),
            ml_dsa: MlDsa65SecretKey::generate(),
        }
    }

    pub fn from_seeds(ed25519_seed: &[u8; 32], ml_dsa_seed: &[u8; 32]) -> Self {
        Self {
            ed25519: Ed25519SecretKey::from_seed(ed25519_seed),
            ml_dsa: MlDsa65SecretKey::from_seed(ml_dsa_seed),
        }
    }

    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed25519: self.ed25519.public_key(),
            ml_dsa: self.ml_dsa.public_key(),
        }
    }

    /// Produce both signatures. Both algorithms are always included.
    pub fn sign(&self, message: &[u8]) -> Vec<HybridSignature> {
        vec![
            HybridSignature {
                alg: SigAlgorithm::Ed25519,
                key_id: self.ed25519.public_key().key_id(),
                sig: self.ed25519.sign(message).to_vec(),
            },
            HybridSignature {
                alg: SigAlgorithm::MlDsa65,
                key_id: self.ml_dsa.public_key().key_id(),
                sig: self.ml_dsa.sign(message),
            },
        ]
    }
}

impl HybridPublicKey {
    /// Verify that *both* required algorithms are present and valid over
    /// `message`. Missing or duplicate algorithms are rejected.
    pub fn verify_hybrid(
        &self,
        message: &[u8],
        signatures: &[HybridSignature],
    ) -> Result<(), CryptoError> {
        let mut saw_ed = false;
        let mut saw_mldsa = false;
        for sig in signatures {
            match sig.alg {
                SigAlgorithm::Ed25519 => {
                    if saw_ed {
                        return Err(CryptoError::DuplicateAlgorithm("ed25519"));
                    }
                    saw_ed = true;
                    self.ed25519.verify(message, &sig.sig)?;
                }
                SigAlgorithm::MlDsa65 => {
                    if saw_mldsa {
                        return Err(CryptoError::DuplicateAlgorithm("ml-dsa-65"));
                    }
                    saw_mldsa = true;
                    self.ml_dsa.verify(message, &sig.sig)?;
                }
            }
        }
        if !saw_ed {
            return Err(CryptoError::MissingAlgorithm("ed25519"));
        }
        if !saw_mldsa {
            return Err(CryptoError::MissingAlgorithm("ml-dsa-65"));
        }
        Ok(())
    }
}

/// Verify a single signature from raw metadata key bytes. Used by `trust` when
/// checking metadata signed by role keys that are stored per-algorithm.
pub fn verify_one(
    alg: SigAlgorithm,
    public_key_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    match alg {
        SigAlgorithm::Ed25519 => {
            Ed25519PublicKey::from_bytes(public_key_bytes)?.verify(message, signature)
        }
        SigAlgorithm::MlDsa65 => {
            MlDsa65PublicKey::from_bytes(public_key_bytes)?.verify(message, signature)
        }
    }
}

// ---------------------------------------------------------------------------
// KeyStore trait + file-backed implementation (§6.2, §8.2, §11)
// ---------------------------------------------------------------------------

/// Storage abstraction for the agent's long-lived identity key. Production uses
/// a TPM-sealed implementation (`tss-esapi`); the lab uses [`FileKeyStore`].
pub trait KeyStore {
    fn load_or_create(&self) -> Result<HybridSecretKey, CryptoError>;
}

/// A lab-grade keystore backed by a single 0600 file containing the two 32-byte
/// seeds. Compiled only with the `lab-keystore` feature (or in unit tests) —
/// release builds must use a TPM/OS-backed [`KeyStore`] instead.
#[cfg(any(test, feature = "lab-keystore"))]
pub struct FileKeyStore {
    path: PathBuf,
}

#[cfg(any(test, feature = "lab-keystore"))]
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredKey {
    ed25519_seed: String,
    ml_dsa_seed: String,
}

#[cfg(any(test, feature = "lab-keystore"))]
impl FileKeyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(any(test, feature = "lab-keystore"))]
impl KeyStore for FileKeyStore {
    fn load_or_create(&self) -> Result<HybridSecretKey, CryptoError> {
        if self.path.exists() {
            let data = std::fs::read_to_string(&self.path)
                .map_err(|e| CryptoError::Keystore(e.to_string()))?;
            let stored: StoredKey =
                serde_json::from_str(&data).map_err(|e| CryptoError::Keystore(e.to_string()))?;
            let ed = hex::decode(&stored.ed25519_seed)
                .map_err(|e| CryptoError::Keystore(e.to_string()))?;
            let ml = hex::decode(&stored.ml_dsa_seed)
                .map_err(|e| CryptoError::Keystore(e.to_string()))?;
            let ed: [u8; 32] = ed
                .try_into()
                .map_err(|_| CryptoError::Keystore("bad ed25519 seed length".into()))?;
            let ml: [u8; 32] = ml
                .try_into()
                .map_err(|_| CryptoError::Keystore("bad ml-dsa seed length".into()))?;
            return Ok(HybridSecretKey::from_seeds(&ed, &ml));
        }

        let key = HybridSecretKey::generate();
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| CryptoError::Keystore(e.to_string()))?;
            set_mode(parent, 0o700)?;
        }
        let stored = StoredKey {
            ed25519_seed: hex::encode(key.ed25519.to_seed()),
            ml_dsa_seed: hex::encode(key.ml_dsa.to_seed()),
        };
        let data =
            serde_json::to_string(&stored).map_err(|e| CryptoError::Keystore(e.to_string()))?;
        write_private(&self.path, data.as_bytes())?;
        Ok(key)
    }
}

#[cfg(all(unix, any(test, feature = "lab-keystore")))]
fn set_mode(path: &Path, mode: u32) -> Result<(), CryptoError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| CryptoError::Keystore(e.to_string()))
}

#[cfg(all(not(unix), any(test, feature = "lab-keystore")))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), CryptoError> {
    Ok(())
}

#[cfg(any(test, feature = "lab-keystore"))]
fn write_private(path: &Path, data: &[u8]) -> Result<(), CryptoError> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| CryptoError::Keystore(e.to_string()))?;
        f.write_all(data)
            .map_err(|e| CryptoError::Keystore(e.to_string()))?;
    }
    #[cfg(not(unix))]
    {
        let mut f =
            std::fs::File::create(path).map_err(|e| CryptoError::Keystore(e.to_string()))?;
        f.write_all(data)
            .map_err(|e| CryptoError::Keystore(e.to_string()))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal WebAuthn assertion verifier (§6.2, §9.3)
// ---------------------------------------------------------------------------

/// A human approver's WebAuthn public key. The COSE key an authenticator returns
/// at enrollment is converted to one of these forms and published in the signed
/// approver-set metadata.
#[derive(Clone)]
pub enum WebAuthnPublicKey {
    Ed25519(Ed25519PublicKey),
    P256(p256::ecdsa::VerifyingKey),
}

impl WebAuthnPublicKey {
    /// Build from the algorithm string used in approver-set metadata and SEC1/
    /// raw key bytes. `alg` is one of `eddsa`/`es256`.
    pub fn from_alg_and_bytes(alg: &str, bytes: &[u8]) -> Result<Self, CryptoError> {
        match alg.to_ascii_lowercase().as_str() {
            "eddsa" | "ed25519" => Ok(WebAuthnPublicKey::Ed25519(Ed25519PublicKey::from_bytes(
                bytes,
            )?)),
            "es256" | "p-256" => Ok(WebAuthnPublicKey::P256(
                p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?,
            )),
            other => Err(CryptoError::InvalidPublicKey(format!(
                "unsupported webauthn alg {other}"
            ))),
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        match self {
            WebAuthnPublicKey::Ed25519(k) => k.verify(message, signature),
            WebAuthnPublicKey::P256(vk) => {
                use p256::ecdsa::signature::Verifier as _;
                let sig = p256::ecdsa::Signature::from_der(signature)
                    .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
                vk.verify(message, &sig)
                    .map_err(|_| CryptoError::VerificationFailed("es256"))
            }
        }
    }
}

/// Raw WebAuthn assertion bytes (base64 already decoded by the caller).
pub struct Assertion<'a> {
    pub authenticator_data: &'a [u8],
    pub client_data_json: &'a [u8],
    pub signature: &'a [u8],
}

/// What the agent expects an assertion to be bound to (§9.3).
pub struct WebAuthnExpectations<'a> {
    pub challenge: &'a [u8; 32],
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub require_user_verification: bool,
}

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

/// Verify a WebAuthn assertion exactly as §9.3 requires: rpIdHash, UP/UV flags,
/// `type`/`challenge`/`origin` in clientDataJSON, then the signature over
/// `authenticatorData || SHA-256(clientDataJSON)`.
pub fn verify_webauthn_assertion(
    key: &WebAuthnPublicKey,
    assertion: &Assertion<'_>,
    expected: &WebAuthnExpectations<'_>,
) -> Result<(), CryptoError> {
    let auth = assertion.authenticator_data;
    if auth.len() < 37 {
        return Err(CryptoError::WebAuthn("authenticatorData too short"));
    }
    let rp_id_hash = &auth[0..32];
    if sha256(expected.rp_id.as_bytes()) != rp_id_hash {
        return Err(CryptoError::WebAuthn("rpIdHash mismatch"));
    }
    let flags = auth[32];
    if flags & FLAG_UP == 0 {
        return Err(CryptoError::WebAuthn("user presence flag not set"));
    }
    if expected.require_user_verification && flags & FLAG_UV == 0 {
        return Err(CryptoError::WebAuthn("user verification flag not set"));
    }

    let client: serde_json::Value = serde_json::from_slice(assertion.client_data_json)
        .map_err(|_| CryptoError::WebAuthn("clientDataJSON not valid JSON"))?;
    if client.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err(CryptoError::WebAuthn("clientData.type is not webauthn.get"));
    }
    let challenge_b64 = client
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or(CryptoError::WebAuthn("clientData.challenge missing"))?;
    let challenge = proto::b64url_decode(challenge_b64)
        .map_err(|_| CryptoError::WebAuthn("clientData.challenge not base64url"))?;
    if challenge != expected.challenge {
        return Err(CryptoError::WebAuthn("challenge mismatch"));
    }
    if client.get("origin").and_then(|v| v.as_str()) != Some(expected.origin) {
        return Err(CryptoError::WebAuthn("origin mismatch"));
    }

    let mut signed = Vec::with_capacity(auth.len() + 32);
    signed.extend_from_slice(auth);
    signed.extend_from_slice(&sha256(assertion.client_data_json));
    key.verify(&signed, assertion.signature)
}

/// Verify a WebAuthn assertion from proto Approval fields (base64url decoded).
pub fn verify_webauthn_approval(
    key: &WebAuthnPublicKey,
    authenticator_data_b64url: &str,
    client_data_json_b64url: &str,
    signature_b64url: &str,
    challenge: &[u8; 32],
    rp_id: &str,
    origin: &str,
) -> Result<(), CryptoError> {
    let auth = proto::b64url_decode(authenticator_data_b64url)
        .map_err(|_| CryptoError::WebAuthn("authenticatorData not base64url"))?;
    let client = proto::b64url_decode(client_data_json_b64url)
        .map_err(|_| CryptoError::WebAuthn("clientDataJSON not base64url"))?;
    let sig = proto::b64url_decode(signature_b64url)
        .map_err(|_| CryptoError::WebAuthn("signature not base64url"))?;
    let assertion = Assertion {
        authenticator_data: &auth,
        client_data_json: &client,
        signature: &sig,
    };
    let expected = WebAuthnExpectations {
        challenge,
        rp_id,
        origin,
        require_user_verification: true,
    };
    verify_webauthn_assertion(key, &assertion, &expected)
}

// ---------------------------------------------------------------------------
// Agent identity derivation (§8.3)
// ---------------------------------------------------------------------------

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `agent_id = base32(SHA-256(ed25519_pub || ml_dsa_pub))[..26]`, RFC 4648
/// base32 uppercase unpadded. Single source of truth: the agent derives its
/// own id with this, and ingest re-derives it at enrollment to bind the
/// claimed `agent_id` to the presented identity keys.
pub fn agent_id(public: &HybridPublicKey) -> String {
    let mut material = Vec::with_capacity(32 + public.ml_dsa.to_bytes().len());
    material.extend_from_slice(&public.ed25519.to_bytes());
    material.extend_from_slice(&public.ml_dsa.to_bytes());
    base32_encode(&sha256(&material))[..26].to_string()
}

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
    fn ed25519_roundtrip_and_seed() {
        let k = Ed25519SecretKey::generate();
        let msg = b"hello";
        let sig = k.sign(msg);
        k.public_key().verify(msg, &sig).unwrap();
        assert!(k.public_key().verify(b"other", &sig).is_err());

        let seed = k.to_seed();
        let k2 = Ed25519SecretKey::from_seed(&seed);
        assert_eq!(k.public_key().to_bytes(), k2.public_key().to_bytes());
    }

    #[test]
    fn ml_dsa_roundtrip_and_seed() {
        let k = MlDsa65SecretKey::generate();
        let msg = b"hello";
        let sig = k.sign(msg);
        k.public_key().verify(msg, &sig).unwrap();
        assert!(k.public_key().verify(b"other", &sig).is_err());

        let seed = k.to_seed();
        let k2 = MlDsa65SecretKey::from_seed(&seed);
        assert_eq!(k.public_key().to_bytes(), k2.public_key().to_bytes());
    }

    #[test]
    fn hybrid_requires_both_and_rejects_missing() {
        let k = HybridSecretKey::generate();
        let pk = k.public_key();
        let msg = b"signed job";
        let sigs = k.sign(msg);
        pk.verify_hybrid(msg, &sigs).unwrap();

        // Drop ML-DSA -> must fail (Phase 6: reject in all modes).
        let only_ed: Vec<_> = sigs
            .iter()
            .filter(|s| s.alg == SigAlgorithm::Ed25519)
            .cloned()
            .collect();
        assert!(matches!(
            pk.verify_hybrid(msg, &only_ed),
            Err(CryptoError::MissingAlgorithm("ml-dsa-65"))
        ));

        // Drop Ed25519 -> must fail.
        let only_ml: Vec<_> = sigs
            .iter()
            .filter(|s| s.alg == SigAlgorithm::MlDsa65)
            .cloned()
            .collect();
        assert!(matches!(
            pk.verify_hybrid(msg, &only_ml),
            Err(CryptoError::MissingAlgorithm("ed25519"))
        ));

        // Tamper message -> must fail.
        assert!(pk.verify_hybrid(b"tampered", &sigs).is_err());
    }

    #[test]
    fn hybrid_rejects_duplicate_alg() {
        let k = HybridSecretKey::generate();
        let pk = k.public_key();
        let sigs = k.sign(b"m");
        let mut dup = sigs.clone();
        dup.push(sigs[0].clone());
        assert!(matches!(
            pk.verify_hybrid(b"m", &dup),
            Err(CryptoError::DuplicateAlgorithm(_))
        ));
    }

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn agent_id_derived_from_identity_key() {
        let k = HybridSecretKey::generate();
        let id = agent_id(&k.public_key());
        assert_eq!(id.len(), 26);
        assert!(id.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        // Same public key -> same id; different key -> different id.
        assert_eq!(id, agent_id(&k.public_key()));
        assert_ne!(id, agent_id(&HybridSecretKey::generate().public_key()));
    }

    #[test]
    fn key_id_is_stable_and_16_hex() {
        let k = Ed25519SecretKey::generate();
        let id = k.public_key().key_id();
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn sha256_known_vector() {
        // SHA-256 of the empty string.
        assert_eq!(
            hex::encode(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
