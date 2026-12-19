//! TLS-CA certificate issuance (§7.1).
//!
//! `CaIssuer` wraps the lab/online `tls-ca` intermediate: it loads the CA
//! certificate + key once, then signs agent client-cert CSRs. Issuance rules:
//!
//! - the CSR self-signature is verified by rcgen before anything is signed
//! - the issued cert's SAN is *always* the SPIFFE URI we compute — SANs or
//!   other extensions requested in the CSR are never copied through
//! - `is_ca` is forced to `NoCa`, EKU is `clientAuth` only, key usage is
//!   `digitalSignature` (TLS 1.3 client auth never needs key transport)
//! - agent certs live 7 days (§7.1); `not_before` is backdated 5 minutes for
//!   clock skew

use crate::{agent_san_uri, PkiError};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls_pki_types::pem::PemObject;
use time::OffsetDateTime;
use x509_parser::prelude::FromDer;

/// Agent client-cert lifetime per spec §7.1.
pub const AGENT_CERT_TTL_SECS: i64 = 7 * 24 * 60 * 60;
/// Backdate `not_before` to tolerate agent clock skew.
const NOT_BEFORE_SKEW_SECS: i64 = 300;

#[derive(Debug)]
pub struct IssuedCert {
    /// PEM: issued leaf certificate followed by the CA chain.
    pub cert_chain_pem: String,
}

/// The `tls-ca` issuer. Holds the CA signing key in memory; construct once at
/// startup and share.
#[derive(Debug)]
pub struct CaIssuer {
    issuer: Issuer<'static, KeyPair>,
    chain_pem: String,
    /// Issued-cert lifetime in seconds. Defaults to the spec §7.1 value;
    /// labs may shorten it via [`CaIssuer::set_cert_ttl_secs`] so renewal
    /// paths are exercised in bounded acceptance runs.
    cert_ttl_secs: i64,
}

impl CaIssuer {
    /// Load a CA from PEM cert + PEM private key (PKCS#8/SEC1/PKCS#1).
    /// Fails if the key does not match the certificate's public key.
    pub fn load(cert_pem: &str, key_pem: &str) -> Result<Self, PkiError> {
        let key = KeyPair::from_pem(key_pem).map_err(|_| PkiError::BadCaKey)?;
        // The issuer parses the cert lazily; verify key<->cert binding up
        // front so a mismatched pair can never sign.
        let cert_der = rustls_pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|_| PkiError::BadCaCert)?;
        let cert_spki = crate::san::spki_tlv_from_cert_der(cert_der.as_ref())
            .map_err(|_| PkiError::BadCaCert)?;
        let key_spki = <KeyPair as rcgen::PublicKeyData>::subject_public_key_info(&key);
        if cert_spki != key_spki {
            return Err(PkiError::BadCaKey);
        }
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(|_| PkiError::BadCaCert)?;
        Ok(Self {
            issuer,
            chain_pem: cert_pem.to_string(),
            cert_ttl_secs: AGENT_CERT_TTL_SECS,
        })
    }

    /// Override the issued-cert lifetime. Must be positive; there is no
    /// upper bound because this is an operator/lab control, not agent input.
    pub fn set_cert_ttl_secs(&mut self, secs: i64) -> Result<(), PkiError> {
        if secs <= 0 {
            return Err(PkiError::InvalidTtl);
        }
        self.cert_ttl_secs = secs;
        Ok(())
    }

    /// Generate a fresh CA + key in memory. Intended for tests and lab
    /// tooling — production CA keys are managed offline and loaded via
    /// [`CaIssuer::load`].
    pub fn generate_test_ca() -> Result<(Self, String, String), PkiError> {
        let key = KeyPair::generate().map_err(|_| PkiError::BadCaKey)?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.self_signed(&key).map_err(|_| PkiError::BadCaCert)?;
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        let ca = Self::load(&cert_pem, &key_pem)?;
        Ok((ca, cert_pem, key_pem))
    }

    /// Sign `csr_pem` into an agent client cert whose only SAN is
    /// `spiffe://<trust_domain>/tenant/<tenant_id>/agent/<agent_id>`.
    ///
    /// `serial` must be unique per issued cert (ingest's counter). `now` is
    /// unix seconds.
    pub fn issue_agent_cert(
        &self,
        csr_pem: &str,
        trust_domain: &str,
        tenant_id: &str,
        agent_id: &str,
        serial: u64,
        now: i64,
    ) -> Result<IssuedCert, PkiError> {
        let csr =
            CertificateSigningRequestParams::from_pem(csr_pem).map_err(|_| PkiError::BadCsr)?;

        let san_uri = agent_san_uri(trust_domain, tenant_id, agent_id);
        let san = Ia5String::try_from(san_uri.as_str()).map_err(|_| PkiError::BadSan)?;

        let mut params = CertificateParams::default();
        // Keep the CSR's subject DN for operator readability; all authority
        // comes from the SAN we set, never from CSR-requested extensions.
        params.distinguished_name = csr.params.distinguished_name.clone();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![SanType::URI(san)];
        params.serial_number = Some(SerialNumber::from(serial));
        params.not_before =
            OffsetDateTime::from_unix_timestamp(now.saturating_sub(NOT_BEFORE_SKEW_SECS))
                .map_err(|_| PkiError::BadCsr)?;
        params.not_after =
            OffsetDateTime::from_unix_timestamp(now.saturating_add(self.cert_ttl_secs))
                .map_err(|_| PkiError::BadCsr)?;

        let cert = params
            .signed_by(&csr.public_key, &self.issuer)
            .map_err(|_| PkiError::Issuance)?;
        let leaf = cert.pem();
        Ok(IssuedCert {
            cert_chain_pem: format!("{leaf}{}", self.chain_pem),
        })
    }

    /// The CA chain PEM to hand to agents as part of the trust bundle when
    /// they do not already have it.
    pub fn chain_pem(&self) -> &str {
        &self.chain_pem
    }
}

/// Build a CSR PEM for a freshly generated P-256 key pair (agent enroll).
/// Returns `(csr_pem, key_pem)` — the caller persists `key_pem` (0600) and
/// sends `csr_pem` to ingest.
pub fn generate_client_csr(common_name: &str) -> Result<(String, String), PkiError> {
    let key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_| PkiError::BadCsr)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let csr = params
        .serialize_request(&key)
        .map_err(|_| PkiError::BadCsr)?;
    let csr_pem = csr.pem().map_err(|_| PkiError::BadCsr)?;
    let key_pem = key.serialize_pem();
    Ok((csr_pem, key_pem))
}

/// Build a CSR PEM for an existing PEM private key (agent renew).
pub fn csr_for_key(key_pem: &str, common_name: &str) -> Result<String, PkiError> {
    let key = KeyPair::from_pem(key_pem).map_err(|_| PkiError::BadCsr)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let csr = params
        .serialize_request(&key)
        .map_err(|_| PkiError::BadCsr)?;
    csr.pem().map_err(|_| PkiError::BadCsr)
}

/// Parse the first certificate in `pem` and return its validity window as
/// `(not_before, not_after)` unix seconds. Used by the agent daemon to
/// schedule renewal at 2/3 of the cert lifetime (§8.8).
pub fn cert_validity_window_pem(pem: &str) -> Result<(i64, i64), PkiError> {
    let der = rustls_pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| PkiError::BadCert)?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der.as_ref())
        .map_err(|_| PkiError::BadCert)?;
    let validity = cert.tbs_certificate.validity();
    Ok((
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    ))
}

/// §8.8: renew once the cert is past 2/3 of its validity window.
pub fn cert_needs_renewal(not_before: i64, not_after: i64, now: i64) -> bool {
    let lifetime = not_after.saturating_sub(not_before);
    if lifetime <= 0 {
        return true;
    }
    now >= not_before.saturating_add(lifetime.saturating_mul(2) / 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf_der(cert_chain_pem: &str) -> Vec<u8> {
        let cert = rustls_pki_types::CertificateDer::from_pem_slice(cert_chain_pem.as_bytes())
            .expect("leaf cert PEM");
        cert.as_ref().to_vec()
    }

    #[test]
    fn issues_cert_with_spiffe_san() {
        let (ca, _cert_pem, _key_pem) = CaIssuer::generate_test_ca().unwrap();
        let (csr_pem, _key) = generate_client_csr("agent-1").unwrap();
        let issued = ca
            .issue_agent_cert(
                &csr_pem,
                "safe-endpoint.local",
                "tenant-a",
                "AGENT1",
                42,
                1_000,
            )
            .unwrap();
        // Chain contains leaf + CA.
        assert_eq!(
            issued.cert_chain_pem.matches("BEGIN CERTIFICATE").count(),
            2
        );
        let san = crate::san::extract_spiffe_uri_from_cert_der(&leaf_der(&issued.cert_chain_pem))
            .unwrap();
        assert_eq!(
            san,
            "spiffe://safe-endpoint.local/tenant/tenant-a/agent/AGENT1"
        );
    }

    #[test]
    fn rejects_garbage_and_forged_csr() {
        let (ca, _, _) = CaIssuer::generate_test_ca().unwrap();
        assert!(matches!(
            ca.issue_agent_cert("not a csr", "d", "t", "a", 1, 1_000),
            Err(PkiError::BadCsr)
        ));
        // A CSR whose payload was tampered with fails signature verification.
        let (mut csr_pem, _) = generate_client_csr("agent-1").unwrap();
        let pos = csr_pem.find('A').unwrap();
        csr_pem.replace_range(pos..pos + 1, "B");
        assert!(matches!(
            ca.issue_agent_cert(&csr_pem, "d", "t", "a", 1, 1_000),
            Err(PkiError::BadCsr)
        ));
    }

    #[test]
    fn ca_key_mismatch_fails() {
        let (_ca, cert_pem, _key_pem) = CaIssuer::generate_test_ca().unwrap();
        let (_, other_key_pem) = generate_client_csr("x").unwrap();
        // other_key_pem is a valid EC key but not the CA key.
        assert_eq!(
            CaIssuer::load(&cert_pem, &other_key_pem).unwrap_err(),
            PkiError::BadCaKey
        );
    }

    #[test]
    fn csr_for_existing_key_roundtrip() {
        let (ca, _, _) = CaIssuer::generate_test_ca().unwrap();
        let (_csr, key_pem) = generate_client_csr("agent-2").unwrap();
        let csr2 = csr_for_key(&key_pem, "agent-2-renew").unwrap();
        let issued = ca.issue_agent_cert(&csr2, "d", "t", "a", 7, 1_000).unwrap();
        let san = crate::san::extract_spiffe_uri_from_cert_der(&leaf_der(&issued.cert_chain_pem))
            .unwrap();
        assert_eq!(san, "spiffe://d/tenant/t/agent/a");
    }

    #[test]
    fn validity_window_and_renewal_threshold() {
        let (ca, _, _) = CaIssuer::generate_test_ca().unwrap();
        let (csr_pem, _) = generate_client_csr("agent-3").unwrap();
        let now = 1_000_000i64;
        let issued = ca
            .issue_agent_cert(&csr_pem, "d", "t", "a", 9, now)
            .unwrap();
        // Extract just the leaf PEM for the window parse.
        let leaf_pem = issued
            .cert_chain_pem
            .split("-----END CERTIFICATE-----")
            .next()
            .unwrap()
            .to_string()
            + "-----END CERTIFICATE-----\n";
        let (nb, na) = cert_validity_window_pem(&leaf_pem).unwrap();
        // Window spans the TTL plus the not_before skew backdate.
        assert_eq!(na - nb, AGENT_CERT_TTL_SECS + NOT_BEFORE_SKEW_SECS);
        assert_eq!(nb, now - NOT_BEFORE_SKEW_SECS);
        // Fresh cert: no renewal. Past 2/3: renewal due.
        assert!(!cert_needs_renewal(nb, na, now));
        let renew_at = nb + (na - nb) * 2 / 3;
        assert!(cert_needs_renewal(nb, na, renew_at));
        assert!(cert_needs_renewal(nb, na, na + 1));
        // Degenerate window renews immediately.
        assert!(cert_needs_renewal(100, 100, 100));
        // Garbage PEM fails closed.
        assert_eq!(cert_validity_window_pem("not pem"), Err(PkiError::BadCert));
    }
}
