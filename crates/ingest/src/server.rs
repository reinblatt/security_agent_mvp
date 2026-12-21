use crate::tls::{build_enroll_server_config, build_mtls_server_config, ServerTlsFiles};
use crate::{IngestError, IngestService, RenewRequest};
use pki::EnrollmentRequest;
use proto::{DispatchRequest, JobResultReport};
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
                    // The enroll listener also serves the lab-only, token-
                    // guarded `POST /dispatch` control-plane shim.
                    let _ = handle_conn(&mut tls, &svc, None, true).await;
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
                    let _ = handle_conn(&mut tls, &svc, san.as_deref(), false).await;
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
    allow_dispatch: bool,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Read the request head (bounded), then the body per Content-Length.
    // Inventory payloads exceed the old fixed 16 KiB buffer, so the body is
    // streamed explicitly with a hard cap.
    const MAX_HEAD: usize = 64 * 1024;
    const MAX_BODY: usize = 4 * 1024 * 1024;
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
    let headers: Vec<(String, String)> = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let content_length = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok());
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
        ("POST", "/dispatch") if allow_dispatch => {
            // Lab-only control-plane shim: requires the shared dispatch token.
            // Disabled entirely when no token is configured.
            if !dispatch_authorized(svc, &headers).await {
                ("403 Forbidden", "{\"error\":\"forbidden\"}".into())
            } else {
                match serde_json::from_str::<DispatchRequest>(body) {
                    Ok(r) => {
                        let mut svc = svc.lock().await;
                        match svc.enqueue_job(&r.agent_id, r.envelope) {
                            Ok(()) => ("200 OK", "{\"ok\":true}".into()),
                            Err(e) => err_response(e),
                        }
                    }
                    Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
                }
            }
        }
        // Control-plane read shim (lab): latest inventory snapshot per agent.
        // Same shared-token guard as /dispatch; production replaces this with
        // an authenticated internal channel.
        ("GET", "/inventory") if allow_dispatch => {
            if !dispatch_authorized(svc, &headers).await {
                ("403 Forbidden", "{\"error\":\"forbidden\"}".into())
            } else {
                let svc = svc.lock().await;
                (
                    "200 OK",
                    serde_json::to_string(&svc.inventory_snapshots())
                        .unwrap_or_else(|_| "[]".into()),
                )
            }
        }
        ("GET", "/results") if allow_dispatch => {
            if !dispatch_authorized(svc, &headers).await {
                ("403 Forbidden", "{\"error\":\"forbidden\"}".into())
            } else {
                let svc = svc.lock().await;
                (
                    "200 OK",
                    serde_json::to_string(&svc.results()).unwrap_or_else(|_| "[]".into()),
                )
            }
        }
        // Module-rollout health counters (§11 Phase 7): same shared-token
        // guard as /results; a rollout controller polls this to apply the
        // canary error-rate halt threshold.
        ("GET", "/module-stats") if allow_dispatch => {
            if !dispatch_authorized(svc, &headers).await {
                ("403 Forbidden", "{\"error\":\"forbidden\"}".into())
            } else {
                let svc = svc.lock().await;
                (
                    "200 OK",
                    serde_json::to_string(&svc.module_stats()).unwrap_or_else(|_| "[]".into()),
                )
            }
        }
        ("GET", "/audit") if allow_dispatch => {
            if !dispatch_authorized(svc, &headers).await {
                ("403 Forbidden", "{\"error\":\"forbidden\"}".into())
            } else {
                let agent_id = headers
                    .iter()
                    .find(|(k, _)| k == "x-agent-id")
                    .map(|(_, v)| v.clone());
                match agent_id {
                    Some(agent_id) => {
                        let svc = svc.lock().await;
                        (
                            "200 OK",
                            serde_json::to_string(svc.audit_entries(&agent_id))
                                .unwrap_or_else(|_| "[]".into()),
                        )
                    }
                    None => ("400 Bad Request", "{\"error\":\"missing_agent_id\"}".into()),
                }
            }
        }
        // Lab-only durability drill: respond, then exit the process so the
        // container restart policy brings the service back on its persisted
        // state dir. Same shared-token guard as /dispatch; never enabled in
        // production (no dispatch token configured there).
        ("POST", "/admin/restart") if allow_dispatch => {
            if !dispatch_authorized(svc, &headers).await {
                ("403 Forbidden", "{\"error\":\"forbidden\"}".into())
            } else {
                tokio::spawn(async {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    std::process::exit(0);
                });
                ("200 OK", "{\"ok\":true}".into())
            }
        }
        // Scheduled telemetry push (§12): agent posts its inventory JSON on a
        // cadence; identity comes from the verified client-cert SAN.
        ("POST", "/agent/inventory") => match serde_json::from_str::<serde_json::Value>(body) {
            Ok(v) => {
                let mut svc = svc.lock().await;
                match svc.authenticate_client(peer_san) {
                    Ok(id) => match svc.record_inventory(&id.agent_id, v) {
                        Ok(()) => ("200 OK", "{\"ok\":true}".into()),
                        Err(e) => err_response(e),
                    },
                    Err(e) => err_response(e),
                }
            }
            Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
        },
        ("POST", "/agent/result") => match serde_json::from_str::<JobResultReport>(body) {
            Ok(r) => {
                let mut svc = svc.lock().await;
                match svc.authenticate_client(peer_san) {
                    Ok(id) => match svc.record_result(&id.agent_id, r) {
                        Ok(()) => ("200 OK", "{\"ok\":true}".into()),
                        Err(e) => err_response(e),
                    },
                    Err(e) => err_response(e),
                }
            }
            Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
        },
        ("POST", "/agent/audit") => match serde_json::from_str::<proto::AuditUpload>(body) {
            Ok(u) => {
                let mut svc = svc.lock().await;
                match svc.authenticate_client(peer_san) {
                    Ok(id) => match svc.record_audit(&id, u) {
                        Ok(n) => (
                            "200 OK",
                            serde_json::to_string(&serde_json::json!({"stored": n}))
                                .unwrap_or_else(|_| "{\"stored\":0}".into()),
                        ),
                        Err(e) => err_response(e),
                    },
                    Err(e) => err_response(e),
                }
            }
            Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
        },
        ("POST", "/agent/module-report") => {
            match serde_json::from_str::<proto::ModuleReport>(body) {
                Ok(r) => {
                    let mut svc = svc.lock().await;
                    match svc.authenticate_client(peer_san) {
                        Ok(id) => match svc.record_module_report(&id.agent_id, &r) {
                            Ok(()) => ("200 OK", "{\"ok\":true}".into()),
                            Err(e) => err_response(e),
                        },
                        Err(e) => err_response(e),
                    }
                }
                Err(_) => ("400 Bad Request", "{\"error\":\"bad_json\"}".into()),
            }
        }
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
            let mut svc = svc.lock().await;
            match svc.authenticate_client(peer_san) {
                Ok(id) => {
                    let resp = svc.jobs_response(&id);
                    (
                        "200 OK",
                        serde_json::to_string(&resp).unwrap_or_else(|_| {
                            "{\"agent_id\":\"\",\"tenant_id\":\"\",\"jobs\":[]}".into()
                        }),
                    )
                }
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

/// Shared-token guard for the lab-only control-plane shims (`/dispatch`,
/// `/inventory`). Fails closed when no token is configured.
async fn dispatch_authorized(
    svc: &Arc<Mutex<IngestService>>,
    headers: &[(String, String)],
) -> bool {
    let expected = svc.lock().await.dispatch_token().map(str::to_string);
    let presented = headers
        .iter()
        .find(|(k, _)| k == "x-dispatch-token")
        .map(|(_, v)| v.clone());
    match (&expected, &presented) {
        (Some(exp), Some(pres)) => pki::constant_time_eq(exp.as_bytes(), pres.as_bytes()),
        _ => false,
    }
}

fn err_response(e: IngestError) -> (&'static str, String) {
    let status = match e {
        IngestError::Unauthenticated => "401 Unauthorized",
        IngestError::IdentityMismatch => "403 Forbidden",
        IngestError::Enrollment(_) => "400 Bad Request",
        IngestError::BadRequest(_) => "400 Bad Request",
        IngestError::AuditRejected(_) => "403 Forbidden",
    };
    (status, format!("{{\"error\":\"{}\"}}", e))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
