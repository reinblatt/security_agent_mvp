//! PKI and enrollment primitives (§7, §8).
//!
//! This crate owns enrollment-token semantics and agent identity binding rules.
//! Certificate parsing/issuance is intentionally minimal here because the lab
//! environment lacks an X.509 issuance dependency; the security-critical rules
//! (single-use hashed tokens, agent-id derived from key, no overwrite, SAN
//! identity format) are implemented and tested.

pub mod issuer;
pub mod san;

pub use issuer::{
    cert_needs_renewal, cert_validity_window_pem, csr_for_key, generate_client_csr, CaIssuer,
    IssuedCert,
};

use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PkiError {
    #[error("token invalid")]
    TokenInvalid,
    #[error("token expired")]
    TokenExpired,
    #[error("token exhausted")]
    TokenExhausted,
    #[error("agent id mismatch")]
    AgentIdMismatch,
    #[error("agent already enrolled")]
    AgentAlreadyEnrolled,
    #[error("bad san")]
    BadSan,
    #[error("bad csr")]
    BadCsr,
    #[error("bad ca certificate")]
    BadCaCert,
    #[error("bad ca key")]
    BadCaKey,
    #[error("certificate issuance failed")]
    Issuance,
    #[error("unparsable certificate")]
    BadCert,
    #[error("invalid certificate ttl")]
    InvalidTtl,
}

pub fn hash_token(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().into()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_token() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentTokenRecord {
    pub token_hash_hex: String,
    pub tenant_id: String,
    pub env: String,
    pub max_uses: u32,
    pub uses: u32,
    pub expires_at: i64,
    pub created_by: String,
}

impl EnrollmentTokenRecord {
    pub fn new(
        token: &str,
        tenant_id: impl Into<String>,
        env: impl Into<String>,
        max_uses: u32,
        expires_at: i64,
        created_by: impl Into<String>,
    ) -> Self {
        Self {
            token_hash_hex: hex::encode(hash_token(token)),
            tenant_id: tenant_id.into(),
            env: env.into(),
            max_uses,
            uses: 0,
            expires_at,
            created_by: created_by.into(),
        }
    }

    pub fn verify_and_consume(&mut self, token: &str, now: i64) -> Result<(), PkiError> {
        let presented = hash_token(token);
        let expected = hex::decode(&self.token_hash_hex).map_err(|_| PkiError::TokenInvalid)?;
        if !constant_time_eq(&presented, &expected) {
            return Err(PkiError::TokenInvalid);
        }
        if now > self.expires_at {
            return Err(PkiError::TokenExpired);
        }
        if self.uses >= self.max_uses {
            return Err(PkiError::TokenExhausted);
        }
        self.uses += 1;
        Ok(())
    }
}

/// SPIFFE-style agent SAN (§7.1).
pub fn agent_san_uri(trust_domain: &str, tenant_id: &str, agent_id: &str) -> String {
    format!("spiffe://{trust_domain}/tenant/{tenant_id}/agent/{agent_id}")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentIdentity {
    pub trust_domain: String,
    pub tenant_id: String,
    pub agent_id: String,
}

pub fn parse_agent_san_uri(uri: &str) -> Result<AgentIdentity, PkiError> {
    let rest = uri.strip_prefix("spiffe://").ok_or(PkiError::BadSan)?;
    let mut parts = rest.splitn(2, '/');
    let trust_domain = parts.next().ok_or(PkiError::BadSan)?;
    let tail = parts.next().ok_or(PkiError::BadSan)?;
    let mut segs = tail.split('/');
    let (Some("tenant"), Some(tenant_id), Some("agent"), Some(agent_id), None) = (
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
    ) else {
        return Err(PkiError::BadSan);
    };
    if trust_domain.is_empty() || tenant_id.is_empty() || agent_id.is_empty() {
        return Err(PkiError::BadSan);
    }
    if !is_safe_id(tenant_id) || !is_safe_id(agent_id) || !is_safe_domain(trust_domain) {
        return Err(PkiError::BadSan);
    }
    Ok(AgentIdentity {
        trust_domain: trust_domain.to_string(),
        tenant_id: tenant_id.to_string(),
        agent_id: agent_id.to_string(),
    })
}

fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn is_safe_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
}

/// Enrollment request as seen by ingest after transport identity is established.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    pub token: String,
    pub agent_id: String,
    pub tenant_id: String,
    pub csr_pem: String,
    pub hostname: String,
    pub os: String,
    pub machine_id_hash: String,
    /// Hex-encoded Ed25519 audit-identity public key (§13). Bound at
    /// enrollment so ingest can verify agent-signed audit entries; the mTLS
    /// cert key is a separate credential.
    #[serde(default)]
    pub identity_ed25519: String,
    /// Hex-encoded ML-DSA-65 audit-identity public key (§13).
    #[serde(default)]
    pub identity_ml_dsa: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentRecord {
    pub agent_id: String,
    pub tenant_id: String,
    pub env: String,
    pub hostname: String,
    pub os: String,
    pub machine_id_hash: String,
    pub cert_serial: String,
    pub revoked: bool,
    /// Audit-identity public keys bound at enrollment (§13). Empty when the
    /// agent was provisioned without them; audit upload then fails closed.
    #[serde(default)]
    pub identity_ed25519: String,
    #[serde(default)]
    pub identity_ml_dsa: String,
}

/// In-memory enrollment store enforcing §8 rules.
///
/// `Serialize`/`Deserialize` exist so ingest can snapshot the store to disk
/// for restart durability; the maps are private and only round-trip through
/// serde.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct EnrollmentStore {
    tokens: std::collections::BTreeMap<String, EnrollmentTokenRecord>,
    agents: std::collections::BTreeMap<String, EnrollmentRecord>,
}

impl EnrollmentStore {
    pub fn insert_token(&mut self, record: EnrollmentTokenRecord) {
        self.tokens.insert(record.token_hash_hex.clone(), record);
    }

    pub fn insert_agent(&mut self, record: EnrollmentRecord) {
        self.agents.insert(record.agent_id.clone(), record);
    }

    pub fn enroll(
        &mut self,
        req: &EnrollmentRequest,
        now: i64,
        cert_serial: String,
    ) -> Result<EnrollmentRecord, PkiError> {
        let hash_hex = hex::encode(hash_token(&req.token));
        let token = self
            .tokens
            .get_mut(&hash_hex)
            .ok_or(PkiError::TokenInvalid)?;

        // Verify token validity (constant-time compare) without consuming yet.
        let presented = hash_token(&req.token);
        let expected = hex::decode(&token.token_hash_hex).map_err(|_| PkiError::TokenInvalid)?;
        if !constant_time_eq(&presented, &expected) {
            return Err(PkiError::TokenInvalid);
        }
        if now > token.expires_at {
            return Err(PkiError::TokenExpired);
        }
        if token.uses >= token.max_uses {
            return Err(PkiError::TokenExhausted);
        }
        if req.tenant_id != token.tenant_id {
            return Err(PkiError::TokenInvalid);
        }
        if let Some(existing) = self.agents.get(&req.agent_id) {
            if !existing.revoked {
                return Err(PkiError::AgentAlreadyEnrolled);
            }
            // Admin reset revoked the old cert; allow re-enrollment of the same
            // identity (agent_id is derived from the key) with a new cert.
        }

        token.uses += 1;
        let record = EnrollmentRecord {
            agent_id: req.agent_id.clone(),
            tenant_id: token.tenant_id.clone(),
            env: token.env.clone(),
            hostname: req.hostname.clone(),
            os: req.os.clone(),
            machine_id_hash: req.machine_id_hash.clone(),
            cert_serial,
            revoked: false,
            identity_ed25519: req.identity_ed25519.clone(),
            identity_ml_dsa: req.identity_ml_dsa.clone(),
        };
        self.agents.insert(record.agent_id.clone(), record.clone());
        Ok(record)
    }

    /// Record the serial of a renewed client cert (§8.8). Old serials remain
    /// valid until expiry; revocation is tracked separately.
    pub fn set_cert_serial(&mut self, agent_id: &str, cert_serial: String) -> bool {
        if let Some(a) = self.agents.get_mut(agent_id) {
            a.cert_serial = cert_serial;
            return true;
        }
        false
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<&EnrollmentRecord> {
        self.agents.get(agent_id)
    }

    /// All enrolled agents (admin listing; records carry no secrets).
    pub fn agents(&self) -> impl Iterator<Item = &EnrollmentRecord> {
        self.agents.values()
    }

    /// Whether a token record with this hash is already stored. Used by the
    /// ingest bootstrap path to seed-if-absent without resetting `uses`.
    pub fn has_token(&self, token_hash_hex: &str) -> bool {
        self.tokens.contains_key(token_hash_hex)
    }

    pub fn reset_agent(&mut self, agent_id: &str) -> bool {
        if let Some(a) = self.agents.get_mut(agent_id) {
            a.revoked = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_single_use_and_expiry() {
        let token = generate_token();
        let mut rec = EnrollmentTokenRecord::new(&token, "t1", "prod", 1, 1000, "admin");
        rec.verify_and_consume(&token, 900).unwrap();
        let err = rec.verify_and_consume(&token, 900).unwrap_err();
        assert_eq!(err, PkiError::TokenExhausted);

        let token2 = generate_token();
        let mut rec2 = EnrollmentTokenRecord::new(&token2, "t1", "prod", 1, 1000, "admin");
        assert_eq!(
            rec2.verify_and_consume(&token2, 1001).unwrap_err(),
            PkiError::TokenExpired
        );
    }

    #[test]
    fn token_wrong_value_rejected() {
        let token = generate_token();
        let mut rec = EnrollmentTokenRecord::new(&token, "t1", "prod", 1, 1000, "admin");
        assert_eq!(
            rec.verify_and_consume("wrong", 900).unwrap_err(),
            PkiError::TokenInvalid
        );
    }

    #[test]
    fn san_round_trip() {
        let uri = agent_san_uri("example.com", "tenant-a", "AGENT123");
        let parsed = parse_agent_san_uri(&uri).unwrap();
        assert_eq!(parsed.trust_domain, "example.com");
        assert_eq!(parsed.tenant_id, "tenant-a");
        assert_eq!(parsed.agent_id, "AGENT123");
        assert!(parse_agent_san_uri("https://bad").is_err());
        assert!(parse_agent_san_uri("spiffe://d/tenant//agent/x").is_err());
    }

    #[test]
    fn enrollment_refuses_existing_agent() {
        let mut store = EnrollmentStore::default();
        let token = generate_token();
        store.insert_token(EnrollmentTokenRecord::new(
            &token, "t1", "prod", 1, 1000, "admin",
        ));
        let req = EnrollmentRequest {
            token: token.clone(),
            agent_id: "A1".into(),
            tenant_id: "t1".into(),
            csr_pem: "csr".into(),
            hostname: "h".into(),
            os: "linux".into(),
            machine_id_hash: "m".into(),
            identity_ed25519: String::new(),
            identity_ml_dsa: String::new(),
        };
        let rec = store.enroll(&req, 900, "serial1".into()).unwrap();
        assert_eq!(rec.env, "prod");

        let token2 = generate_token();
        store.insert_token(EnrollmentTokenRecord::new(
            &token2, "t1", "prod", 1, 1000, "admin",
        ));
        let req2 = EnrollmentRequest {
            token: token2,
            ..req.clone()
        };
        assert_eq!(
            store.enroll(&req2, 900, "serial2".into()).unwrap_err(),
            PkiError::AgentAlreadyEnrolled
        );
    }

    #[test]
    fn reset_required_before_reenroll() {
        let mut store = EnrollmentStore::default();
        let token = generate_token();
        store.insert_token(EnrollmentTokenRecord::new(
            &token, "t1", "prod", 1, 1000, "admin",
        ));
        let req = EnrollmentRequest {
            token: token.clone(),
            agent_id: "A1".into(),
            tenant_id: "t1".into(),
            csr_pem: "csr".into(),
            hostname: "h".into(),
            os: "linux".into(),
            machine_id_hash: "m".into(),
            identity_ed25519: String::new(),
            identity_ml_dsa: String::new(),
        };
        store.enroll(&req, 900, "s1".into()).unwrap();

        let token2 = generate_token();
        store.insert_token(EnrollmentTokenRecord::new(
            &token2, "t1", "prod", 1, 1000, "admin",
        ));
        let req2 = EnrollmentRequest {
            token: token2,
            ..req.clone()
        };
        assert_eq!(
            store.enroll(&req2, 900, "s2".into()).unwrap_err(),
            PkiError::AgentAlreadyEnrolled
        );

        assert!(store.reset_agent("A1"));
        let token3 = generate_token();
        store.insert_token(EnrollmentTokenRecord::new(
            &token3, "t1", "prod", 1, 1000, "admin",
        ));
        let req3 = EnrollmentRequest {
            token: token3,
            ..req
        };
        let rec = store.enroll(&req3, 900, "s3".into()).unwrap();
        assert_eq!(rec.cert_serial, "s3");
        assert!(!rec.revoked);
    }
}
