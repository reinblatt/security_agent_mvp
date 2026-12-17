//! Agent mTLS transport configuration (§7.2).
//!
//! Enforces: private root only, TLS 1.3 only, aws-lc-rs provider, hybrid PQ KEX
//! preference, SPKI pinning, and client certificate auth. Missing/unparseable
//! trust material fails closed.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportConfigError {
    #[error("trust bundle missing")]
    MissingTrustBundle,
    #[error("trust bundle empty or unparsable")]
    BadTrustBundle,
    #[error("client identity missing")]
    MissingClientIdentity,
    #[error("client identity unparsable")]
    BadClientIdentity,
    #[error("no tls spki pins configured")]
    MissingPins,
    #[error("invalid tls spki pin")]
    InvalidPin,
    #[error("tls config: {0}")]
    Tls(String),
}

#[derive(Clone, Debug)]
pub struct TransportFiles {
    pub trust_bundle_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub tls_spki_pins: Vec<String>,
    pub server_name: String,
}

impl TransportFiles {
    pub fn load(
        trust_bundle_path: impl AsRef<Path>,
        client_cert_path: impl AsRef<Path>,
        client_key_path: impl AsRef<Path>,
        tls_spki_pins: Vec<String>,
        server_name: impl Into<String>,
    ) -> Result<Self, TransportConfigError> {
        let trust_bundle_pem = std::fs::read(trust_bundle_path.as_ref())
            .map_err(|_| TransportConfigError::MissingTrustBundle)?;
        if trust_bundle_pem.is_empty() {
            return Err(TransportConfigError::BadTrustBundle);
        }
        let client_cert_pem = std::fs::read(client_cert_path.as_ref())
            .map_err(|_| TransportConfigError::MissingClientIdentity)?;
        let client_key_pem = std::fs::read(client_key_path.as_ref())
            .map_err(|_| TransportConfigError::MissingClientIdentity)?;
        if client_cert_pem.is_empty() || client_key_pem.is_empty() {
            return Err(TransportConfigError::MissingClientIdentity);
        }
        validate_pins(&tls_spki_pins)?;
        Ok(Self {
            trust_bundle_pem,
            client_cert_pem,
            client_key_pem,
            tls_spki_pins,
            server_name: server_name.into(),
        })
    }

    /// Load only the server-trust material for the `/enroll` listener, which
    /// does not require (and must not send) a client certificate (§7.3).
    pub fn load_server_only(
        trust_bundle_path: impl AsRef<Path>,
        tls_spki_pins: Vec<String>,
        server_name: impl Into<String>,
    ) -> Result<Self, TransportConfigError> {
        let trust_bundle_pem = std::fs::read(trust_bundle_path.as_ref())
            .map_err(|_| TransportConfigError::MissingTrustBundle)?;
        if trust_bundle_pem.is_empty() {
            return Err(TransportConfigError::BadTrustBundle);
        }
        validate_pins(&tls_spki_pins)?;
        Ok(Self {
            trust_bundle_pem,
            client_cert_pem: Vec::new(),
            client_key_pem: Vec::new(),
            tls_spki_pins,
            server_name: server_name.into(),
        })
    }
}

pub fn validate_pins(pins: &[String]) -> Result<(), TransportConfigError> {
    if pins.is_empty() {
        return Err(TransportConfigError::MissingPins);
    }
    for pin in pins {
        let bytes = hex::decode(pin).map_err(|_| TransportConfigError::InvalidPin)?;
        if bytes.len() != 32 {
            return Err(TransportConfigError::InvalidPin);
        }
    }
    Ok(())
}

/// Shared pinned-verifier construction for both client flavors.
fn pinned_verifier(
    files: &TransportFiles,
) -> Result<Arc<dyn ServerCertVerifier>, TransportConfigError> {
    validate_pins(&files.tls_spki_pins)?;

    let mut roots = rustls::RootCertStore::empty();
    let mut certs = pem_certs(&files.trust_bundle_pem);
    if certs.is_empty() {
        return Err(TransportConfigError::BadTrustBundle);
    }
    for cert in certs.drain(..) {
        roots
            .add(cert)
            .map_err(|e| TransportConfigError::Tls(e.to_string()))?;
    }

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    // Spec §7.2: prefer X25519MLKEM768.
    if provider.kx_groups.is_empty()
        || provider.kx_groups[0].name() != rustls::NamedGroup::X25519MLKEM768
    {
        return Err(TransportConfigError::Tls(
            "X25519MLKEM768 is not the preferred kx group".into(),
        ));
    }

    let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(provider),
    )
    .build()
    .map_err(|e| TransportConfigError::Tls(e.to_string()))?;

    Ok(Arc::new(PinnedServerVerifier {
        inner: webpki,
        pins: files
            .tls_spki_pins
            .iter()
            .map(|p| hex::decode(p).expect("validated"))
            .collect(),
    }))
}

fn tls13_builder(
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, TransportConfigError>
{
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportConfigError::Tls(e.to_string()))
}

pub fn build_client_config(
    files: &TransportFiles,
) -> Result<Arc<ClientConfig>, TransportConfigError> {
    let verifier = pinned_verifier(files)?;
    let builder = tls13_builder()?;

    let client_certs = pem_certs(&files.client_cert_pem);
    if client_certs.is_empty() {
        return Err(TransportConfigError::BadClientIdentity);
    }
    let key = pem_key(&files.client_key_pem)?;

    let config = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(client_certs, key)
        .map_err(|e| TransportConfigError::Tls(e.to_string()))?;
    Ok(Arc::new(config))
}

/// Client config for the `/enroll` listener: same private-root + SPKI-pin
/// verification, but no client certificate is presented.
pub fn build_enroll_client_config(
    files: &TransportFiles,
) -> Result<Arc<ClientConfig>, TransportConfigError> {
    let verifier = pinned_verifier(files)?;
    let builder = tls13_builder()?;
    let config = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct PinnedServerVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<Vec<u8>>,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        // SPKI pin: at least one cert in the presented chain must match.
        let mut chain_ok = false;
        for cert in std::iter::once(end_entity).chain(intermediates.iter()) {
            let spki = spki_der(cert.as_ref())
                .ok_or_else(|| TlsError::General("cannot extract SPKI".into()))?;
            let hash = crypto_sha256(&spki);
            if self.pins.iter().any(|p| p.as_slice() == hash.as_slice()) {
                chain_ok = true;
                break;
            }
        }
        if !chain_ok {
            return Err(TlsError::General("SPKI pin mismatch".into()));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn crypto_sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn pem_certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    rustls_pemfile::certs(&mut &pem[..]).flatten().collect()
}

fn pem_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TransportConfigError> {
    let mut slice: &[u8] = pem;
    let key = rustls_pemfile::private_key(&mut slice)
        .map_err(|_| TransportConfigError::BadClientIdentity)?
        .ok_or(TransportConfigError::BadClientIdentity)?;
    Ok(key)
}

/// Extract SubjectPublicKeyInfo DER from an X.509 certificate DER.
pub fn spki_pin_hex_from_cert_pem(cert_pem: &[u8]) -> Option<String> {
    let cert = pem_certs(cert_pem).into_iter().next()?;
    let spki = spki_der(cert.as_ref())?;
    Some(hex::encode(crypto_sha256(&spki)))
}

pub fn spki_der(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (cert_value, _) = der_read_value(cert_der)?;
    let (tbs_tlv, _) = der_read_tlv(cert_value)?;
    let (tbs_value, _) = der_read_value(tbs_tlv)?;
    let mut rest = tbs_value;
    // optional version [0] EXPLICIT
    if rest.first().copied() == Some(0xa0) {
        let (_, after) = der_read_tlv(rest)?;
        rest = after;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, after) = der_read_tlv(rest)?;
        rest = after;
    }
    let (spki_tlv, _) = der_read_tlv(rest)?;
    Some(spki_tlv.to_vec())
}

fn der_read_tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &input[2..2 + n] {
            len = (len << 8) | (*b as usize);
        }
        (len, 2 + n)
    };
    let total = header_len.checked_add(len)?;
    if input.len() < total {
        return None;
    }
    Some((&input[..total], &input[total..]))
}

fn der_read_value(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tlv, rest) = der_read_tlv(input)?;
    let len_byte = tlv[1];
    let header_len = if len_byte < 0x80 {
        2usize
    } else {
        2 + (len_byte & 0x7f) as usize
    };
    Some((&tlv[header_len..], rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("safe-endpoint-{name}-{}", std::process::id()))
    }

    #[test]
    fn missing_trust_bundle_fails_closed() {
        let cert = tmp("cert.pem");
        let key = tmp("key.pem");
        fs::write(&cert, "cert").unwrap();
        fs::write(&key, "key").unwrap();
        let err = TransportFiles::load(
            tmp("missing-trust.pem"),
            &cert,
            &key,
            vec!["00".repeat(32)],
            "ingest.local",
        )
        .unwrap_err();
        assert!(matches!(err, TransportConfigError::MissingTrustBundle));
        let _ = fs::remove_file(cert);
        let _ = fs::remove_file(key);
    }

    #[test]
    fn missing_pin_fails_closed() {
        let trust = tmp("trust.pem");
        let cert = tmp("cert2.pem");
        let key = tmp("key2.pem");
        fs::write(&trust, "trust").unwrap();
        fs::write(&cert, "cert").unwrap();
        fs::write(&key, "key").unwrap();
        let err = TransportFiles::load(&trust, &cert, &key, vec![], "ingest.local").unwrap_err();
        assert!(matches!(err, TransportConfigError::MissingPins));
        let _ = fs::remove_file(trust);
        let _ = fs::remove_file(cert);
        let _ = fs::remove_file(key);
    }

    #[test]
    fn spki_extractor_matches_openssl() {
        // This test validates the SPKI extractor against openssl. Skip when
        // openssl/sh are unavailable (e.g. native Windows CI) rather than fail.
        let openssl_ok = Command::new("openssl")
            .arg("version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let sh_ok = Command::new("sh")
            .arg("-c")
            .arg("true")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !openssl_ok || !sh_ok {
            eprintln!("skipping spki_extractor_matches_openssl: openssl/sh not available");
            return;
        }

        let dir = tmp("spki");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.pem");
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_cert.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=test-ca",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let cert_pem = fs::read(&ca_cert).unwrap();
        let cert = pem_certs(&cert_pem).pop().unwrap();
        let spki = spki_der(cert.as_ref()).unwrap();
        let hash = hex::encode(crypto_sha256(&spki));

        // `sh` mangles Windows backslash paths; forward slashes work for the
        // openssl binaries on both native Windows and POSIX.
        let cert_arg = ca_cert.to_string_lossy().replace('\\', "/");
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "openssl x509 -in '{cert_arg}' -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | xxd -p -c 256",
            ))
            .output()
            .unwrap();
        let expected = String::from_utf8(out.stdout).unwrap().trim().to_string();
        assert_eq!(hash, expected);
        let _ = fs::remove_dir_all(&dir);
    }
}
