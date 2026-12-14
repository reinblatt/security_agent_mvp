//! Ingest TLS server configuration (§7.3).
//!
//! TLS 1.3 only, aws-lc-rs provider, client auth required. The `/enroll`
//! listener must use a config without client auth (separate listener) while
//! agent routes use this mTLS config.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::ServerConfig;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsConfigError {
    #[error("missing server cert/key")]
    MissingServerIdentity,
    #[error("bad server cert/key")]
    BadServerIdentity,
    #[error("missing client ca")]
    MissingClientCa,
    #[error("bad client ca")]
    BadClientCa,
    #[error("tls config: {0}")]
    Tls(String),
}

pub struct ServerTlsFiles {
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
}

impl ServerTlsFiles {
    pub fn load(
        server_cert: impl AsRef<Path>,
        server_key: impl AsRef<Path>,
        client_ca: impl AsRef<Path>,
    ) -> Result<Self, TlsConfigError> {
        let server_cert_pem =
            std::fs::read(server_cert).map_err(|_| TlsConfigError::MissingServerIdentity)?;
        let server_key_pem =
            std::fs::read(server_key).map_err(|_| TlsConfigError::MissingServerIdentity)?;
        let client_ca_pem =
            std::fs::read(client_ca).map_err(|_| TlsConfigError::MissingClientCa)?;
        if server_cert_pem.is_empty() || server_key_pem.is_empty() {
            return Err(TlsConfigError::BadServerIdentity);
        }
        if client_ca_pem.is_empty() {
            return Err(TlsConfigError::BadClientCa);
        }
        Ok(Self {
            server_cert_pem,
            server_key_pem,
            client_ca_pem,
        })
    }
}

pub fn build_mtls_server_config(
    files: &ServerTlsFiles,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let certs = pem_certs(&files.server_cert_pem);
    if certs.is_empty() {
        return Err(TlsConfigError::BadServerIdentity);
    }
    let key = pem_key(&files.server_key_pem)?;

    let mut roots = rustls::RootCertStore::empty();
    let mut ca_certs = pem_certs(&files.client_ca_pem);
    if ca_certs.is_empty() {
        return Err(TlsConfigError::BadClientCa);
    }
    for cert in ca_certs.drain(..) {
        roots
            .add(cert)
            .map_err(|e| TlsConfigError::Tls(e.to_string()))?;
    }

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    if provider.kx_groups.is_empty()
        || provider.kx_groups[0].name() != rustls::NamedGroup::X25519MLKEM768
    {
        return Err(TlsConfigError::Tls(
            "X25519MLKEM768 is not the preferred kx group".into(),
        ));
    }

    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::new(provider.clone()))
            .build()
            .map_err(|e| TlsConfigError::Tls(e.to_string()))?;

    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsConfigError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| TlsConfigError::Tls(e.to_string()))?;
    Ok(Arc::new(config))
}

pub fn build_enroll_server_config(
    files: &ServerTlsFiles,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let certs = pem_certs(&files.server_cert_pem);
    if certs.is_empty() {
        return Err(TlsConfigError::BadServerIdentity);
    }
    let key = pem_key(&files.server_key_pem)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsConfigError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TlsConfigError::Tls(e.to_string()))?;
    Ok(Arc::new(config))
}

fn pem_certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    let mut out = Vec::new();
    for item in rustls_pemfile::certs(&mut &pem[..]) {
        if let Ok(cert) = item {
            out.push(cert);
        }
    }
    out
}

fn pem_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsConfigError> {
    let mut slice: &[u8] = pem;
    rustls_pemfile::private_key(&mut slice)
        .map_err(|_| TlsConfigError::BadServerIdentity)?
        .ok_or(TlsConfigError::BadServerIdentity)
}
