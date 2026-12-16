use crate::tls::{build_enroll_server_config, build_mtls_server_config, ServerTlsFiles};
use crate::{IngestError, IngestService, RenewRequest};
use pki::EnrollmentRequest;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct IngestServer {
    pub service: Arc<Mutex<IngestService>>,
}

impl IngestServer {
    pub fn new(service: IngestService) -> Self {
        Self {
            service: Arc::new(Mutex::new(service)),
        }
    }

    pub async fn serve_enroll(
        &self,
        listener: TcpListener,
        tls: ServerTlsFiles,
    ) -> std::io::Result<()> {
        let acceptor = TlsAcceptor::from(build_enroll_server_config(&tls).map_err(io_err)?);
        loop {
            let (stream, _) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let svc = self.service.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let _ = handle_conn(&mut tls, &svc, None).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    }

    pub async fn serve_mtls(
        &self,
        listener: TcpListener,
        tls: ServerTlsFiles,
    ) -> std::io::Result<()> {
        let acceptor = TlsAcceptor::from(build_mtls_server_config(&tls).map_err(io_err)?);
        loop {
            let (stream, _) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let svc = self.service.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let san = peer_spiffe_uri(&tls);
                    let _ = handle_conn(&mut tls, &svc, san.as_deref()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    }
}

fn io_err<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

fn peer_spiffe_uri<S>(tls: &tokio_rustls::server::TlsStream<S>) -> Option<String> {
    let (_, conn) = tls.get_ref();
    let certs = conn.peer_certificates()?;
    let cert = certs.first()?;
    pki::san::extract_spiffe_uri_from_cert_der(cert.as_ref()).ok()
}

async fn handle_conn<S>(
    stream: &mut tokio_rustls::server::TlsStream<S>,
    svc: &Arc<Mutex<IngestService>>,
    peer_san: Option<&str>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut read = 0usize;
    loop {
        let n = stream.read(&mut buf[read..]).await?;
        if n == 0 {
            return Ok(());
        }
        read += n;
        if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") || read == buf.len() {
            break;
        }
    }
    let req = String::from_utf8_lossy(&buf[..read]);
    let mut lines = req.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("").trim();

    let (status, json) = match (method, path) {
        ("POST", "/enroll") => match serde_json::from_str::<EnrollmentRequest>(body) {
            Ok(r) => {
                let now = now_unix();
                let mut svc = svc.lock().await;
                match svc.enroll(&r, now) {
                    Ok(resp) => ("200 OK", serde_json::to_string(&resp).unwrap()),
                    Err(e) => err_response(e),
                }
            }
            Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
        },
        ("POST", "/agent/renew") => match serde_json::from_str::<RenewRequest>(body) {
            Ok(r) => {
                let mut svc = svc.lock().await;
                match svc.renew(peer_san, &r) {
                    Ok(resp) => ("200 OK", serde_json::to_string(&resp).unwrap()),
                    Err(e) => err_response(e),
                }
            }
            Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
        },
        ("GET", "/agent/jobs") => {
            let svc = svc.lock().await;
            match svc.authenticate_client(peer_san) {
                Ok(id) => (
                    "200 OK",
                    format!(
                        "{{\"agent_id\":\"{}\",\"tenant_id\":\"{}\",\"jobs\":[]}}",
                        id.agent_id, id.tenant_id
                    ),
                ),
                Err(e) => err_response(e),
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

fn err_response(e: IngestError) -> (&'static str, String) {
    let status = match e {
        IngestError::Unauthenticated => "401 Unauthorized",
        IngestError::IdentityMismatch => "403 Forbidden",
        IngestError::Enrollment(_) => "400 Bad Request",
        IngestError::BadRequest(_) => "400 Bad Request",
    };
    (status, format!("{{\"error\":\"{}\"}}", e))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
