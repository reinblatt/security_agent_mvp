//! mTLS HTTP front for [`CheckpointService`]. TLS 1.3 with required client
//! auth; `/checkpoint` additionally requires the peer cert's SPIFFE SAN to
//! be one of the configured client identities. Same minimal
//! HTTP/1.1-over-rustls pattern as the casvc server.

use crate::{CheckpointService, CkptError};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use trust::AuditCheckpoint;

pub struct CkptFiles {
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
}

impl CkptFiles {
    pub fn load(
        server_cert: impl AsRef<std::path::Path>,
        server_key: impl AsRef<std::path::Path>,
        client_ca: impl AsRef<std::path::Path>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            server_cert_pem: std::fs::read(server_cert)?,
            server_key_pem: std::fs::read(server_key)?,
            client_ca_pem: std::fs::read(client_ca)?,
        })
    }
}

pub fn build_server_config(files: &CkptFiles) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs = rustls_pemfile::certs(&mut &files.server_cert_pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if certs.is_empty() {
        return Err("missing server cert".into());
    }
    let key = rustls_pemfile::private_key(&mut &files.server_key_pem[..])
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing server key".to_string())?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut &files.client_ca_pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?
    {
        roots.add(cert).map_err(|e| e.to_string())?;
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(provider.clone()),
    )
    .build()
    .map_err(|e| e.to_string())?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(config))
}

fn peer_spiffe_uri<S>(tls: &tokio_rustls::server::TlsStream<S>) -> Option<String> {
    let (_, conn) = tls.get_ref();
    let certs = conn.peer_certificates()?;
    let cert = certs.first()?;
    pki::san::extract_spiffe_uri_from_cert_der(cert.as_ref()).ok()
}

pub async fn serve(
    listener: TcpListener,
    files: CkptFiles,
    service: Arc<CheckpointService>,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(build_server_config(&files).map_err(io_err)?);
    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let svc = service.clone();
        tokio::spawn(async move {
            if let Ok(mut tls) = acceptor.accept(stream).await {
                let san = peer_spiffe_uri(&tls);
                let _ = handle_conn(&mut tls, &svc, san.as_deref()).await;
                let _ = tls.shutdown().await;
            }
        });
    }
}

fn io_err<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

async fn handle_conn<S>(
    stream: &mut tokio_rustls::server::TlsStream<S>,
    svc: &Arc<CheckpointService>,
    peer_san: Option<&str>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    const MAX_HEAD: usize = 64 * 1024;
    const MAX_BODY: usize = 256 * 1024;
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HEAD {
            return Ok(());
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head_text = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head_text.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let content_length = head_text
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok());
    if content_length.is_some_and(|len| len > MAX_BODY) {
        let resp =
            "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }
    let mut body_bytes = buf[head_end..].to_vec();
    if let Some(len) = content_length {
        while body_bytes.len() < len {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body_bytes.extend_from_slice(&chunk[..n]);
        }
        body_bytes.truncate(len);
    }
    let body = String::from_utf8_lossy(&body_bytes);
    let body = body.trim();

    let (status, json) = match (method, path) {
        ("GET", "/healthz") => ("200 OK", "{\"ok\":true}".to_string()),
        ("POST", "/checkpoint") => {
            if !svc.client_authorized(peer_san) {
                ("404 Not Found", "{\"error\":\"not_found\"}".to_string())
            } else {
                match serde_json::from_str::<AuditCheckpoint>(body) {
                    Ok(cp) => match svc.publish(&cp) {
                        Ok(signed) => (
                            "200 OK",
                            serde_json::to_string(&signed).unwrap_or_else(|_| "{}".into()),
                        ),
                        Err(CkptError::BadRequest(m)) => {
                            ("400 Bad Request", format!("{{\"error\":\"{m}\"}}"))
                        }
                        Err(CkptError::Conflict(m)) => {
                            ("409 Conflict", format!("{{\"error\":\"{m}\"}}"))
                        }
                        Err(CkptError::Io(e)) => (
                            "500 Internal Server Error",
                            format!("{{\"error\":\"{e}\"}}"),
                        ),
                        Err(CkptError::Trust(e)) => (
                            "500 Internal Server Error",
                            format!("{{\"error\":\"{e}\"}}"),
                        ),
                        Err(CkptError::Crypto(e)) => (
                            "500 Internal Server Error",
                            format!("{{\"error\":\"{e}\"}}"),
                        ),
                    },
                    Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
                }
            }
        }
        _ => ("404 Not Found", "{\"error\":\"not_found\"}".into()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        json.len(),
        json
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}
