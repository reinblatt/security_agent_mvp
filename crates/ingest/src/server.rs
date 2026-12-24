//! Ingest HTTP surface (§7, §8, §11, §12, §13).
//!
//! Standard stack: axum router served over hyper HTTP/1.1 on rustls TLS 1.3.
//! Two listeners share one router:
//!
//! - **enroll** (`build_enroll_server_config`): no client auth; only
//!   `/enroll` is meaningful — agent/control-plane routes fail closed on the
//!   absent peer identity.
//! - **mtls** (`build_mtls_server_config`): client cert required; the peer
//!   cert's SPIFFE SAN is extracted per connection and injected as a request
//!   extension. Agent routes authenticate it via the enrollment store;
//!   control-plane routes additionally require the SAN to be configured via
//!   `--control-plane-san`.
//!
//! Timeouts: 10s header-read, 30s per request — a stalled or oversized
//! exchange cannot pin a worker.

use crate::tls::{build_enroll_server_config, build_mtls_server_config, ServerTlsFiles};
use crate::{IngestError, IngestService, RenewRequest};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use pki::EnrollmentRequest;
use proto::{DispatchRequest, JobResultReport};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use tower::Service;

/// Request body cap (matches the previous hand-rolled reader's 4 MiB).
const MAX_BODY: usize = 4 * 1024 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct IngestServer {
    pub service: Arc<Mutex<IngestService>>,
}

/// Verified peer identity for the connection, injected per request. `None`
/// on the enroll listener (no client auth) — every identity-gated route
/// fails closed on it.
#[derive(Clone, Debug)]
pub struct PeerSan(Option<String>);

#[derive(Clone)]
struct Shared {
    svc: Arc<Mutex<IngestService>>,
    control_plane_sans: Vec<String>,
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
        serve_loop(listener, acceptor, self.shared(Vec::new()), false).await
    }

    pub async fn serve_mtls(
        &self,
        listener: TcpListener,
        tls: ServerTlsFiles,
        control_plane_sans: Vec<String>,
    ) -> std::io::Result<()> {
        let acceptor = TlsAcceptor::from(build_mtls_server_config(&tls).map_err(io_err)?);
        serve_loop(listener, acceptor, self.shared(control_plane_sans), true).await
    }

    fn shared(&self, control_plane_sans: Vec<String>) -> Shared {
        Shared {
            svc: self.service.clone(),
            control_plane_sans,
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

async fn serve_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    shared: Shared,
    extract_peer: bool,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            // Bound the TLS handshake too: header_read_timeout only starts
            // after accept, so a stalled handshake would otherwise pin the
            // task (and its socket) indefinitely.
            let Ok(Ok(tls)) = tokio::time::timeout(
                HEADER_READ_TIMEOUT,
                acceptor.accept(stream),
            )
            .await
            else {
                return;
            };
            let peer = PeerSan(if extract_peer {
                peer_spiffe_uri(&tls)
            } else {
                None
            });
            let app = router(shared);
            let service = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    let mut app = app.clone();
                    let peer = peer.clone();
                    async move {
                        req.extensions_mut().insert(peer);
                        match tokio::time::timeout(REQUEST_TIMEOUT, app.call(req)).await {
                            Ok(res) => res
                                .map_err(|never: Infallible| -> std::io::Error { match never {} }),
                            Err(_) => Ok(axum::http::Response::builder()
                                .status(StatusCode::REQUEST_TIMEOUT)
                                .body(Body::from("{\"error\":\"timeout\"}"))
                                .expect("static response")),
                        }
                    }
                },
            );
            let io = hyper_util::rt::TokioIo::new(tls);
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .keep_alive(true);
            let _ = builder.serve_connection(io, service).await;
        });
    }
}

fn router(shared: Shared) -> Router {
    Router::new()
        .route("/enroll", post(h_enroll))
        .route("/dispatch", post(h_dispatch))
        .route("/inventory", get(h_inventory))
        .route("/results", get(h_results))
        .route("/module-stats", get(h_module_stats))
        .route("/audit", get(h_audit))
        .route("/admin/restart", post(h_admin_restart))
        .route("/admin/enrollment-tokens", post(h_admin_tokens))
        .route("/admin/agents", get(h_admin_agents))
        .route("/admin/agents/revoke", post(h_admin_revoke))
        .route("/agent/inventory", post(h_agent_inventory))
        .route("/agent/result", post(h_agent_result))
        .route("/agent/audit", post(h_agent_audit))
        .route("/agent/module-report", post(h_agent_module_report))
        .route("/agent/renew", post(h_agent_renew))
        .route("/agent/jobs", get(h_agent_jobs))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .with_state(shared)
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<serde_json::Value>)>;
type Err = (StatusCode, Json<serde_json::Value>);

fn err(e: IngestError) -> Err {
    let status = match e {
        IngestError::Unauthenticated => StatusCode::UNAUTHORIZED,
        IngestError::IdentityMismatch => StatusCode::FORBIDDEN,
        IngestError::Enrollment(_) => StatusCode::BAD_REQUEST,
        IngestError::BadRequest(_) => StatusCode::BAD_REQUEST,
        IngestError::CaUpstream(_) => StatusCode::BAD_GATEWAY,
        IngestError::CaRejected(_) => StatusCode::BAD_REQUEST,
        IngestError::AuditRejected(_) => StatusCode::FORBIDDEN,
        IngestError::CkptUpstream(_) => StatusCode::BAD_GATEWAY,
        IngestError::CkptRejected(_) => StatusCode::BAD_REQUEST,
    };
    (status, Json(serde_json::json!({ "error": e.to_string() })))
}

fn bad_json() -> Err {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": "bad_json" })),
    )
}

/// Unauthenticated/mis-scoped control-plane callers get a flat 404, matching
/// the previous server's behavior of not revealing the route exists.
fn forbidden() -> Err {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "not_found" })),
    )
}

fn is_control_plane(shared: &Shared, peer: &PeerSan) -> bool {
    peer.0
        .as_deref()
        .is_some_and(|s| shared.control_plane_sans.iter().any(|c| c == s))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn h_enroll(
    State(shared): State<Shared>,
    Json(req): Json<EnrollmentRequest>,
) -> ApiResult<proto::EnrollResponse> {
    let mut svc = shared.svc.lock().await;
    svc.enroll(&req, now_unix()).map(Json).map_err(err)
}

async fn h_dispatch(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    Json(req): Json<DispatchRequest>,
) -> Result<Json<serde_json::Value>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let mut svc = shared.svc.lock().await;
    svc.enqueue_job(&req.agent_id, req.envelope)
        .map(|_| Json(serde_json::json!({ "ok": true })))
        .map_err(err)
}

async fn h_inventory(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
) -> Result<Json<Vec<crate::InventorySnapshot>>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let svc = shared.svc.lock().await;
    Ok(Json(svc.inventory_snapshots()))
}

async fn h_results(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
) -> Result<Json<Vec<JobResultReport>>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let svc = shared.svc.lock().await;
    Ok(Json(svc.results()))
}

async fn h_module_stats(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
) -> Result<Json<Vec<proto::ModuleStat>>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let svc = shared.svc.lock().await;
    Ok(Json(svc.module_stats()))
}

async fn h_audit(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    headers: HeaderMap,
) -> Result<Json<Vec<proto::AuditEntry>>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let agent_id = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    match agent_id {
        Some(agent_id) => {
            let svc = shared.svc.lock().await;
            Ok(Json(svc.audit_entries(&agent_id).to_vec()))
        }
        None => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "missing_agent_id" })),
        )),
    }
}

/// Lab-only durability drill: respond, then exit so the container restart
/// policy brings the service back on its persisted state. Same
/// control-plane gate as /dispatch.
async fn h_admin_restart(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
) -> Result<Json<serde_json::Value>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        std::process::exit(0);
    });
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// `POST /admin/enrollment-tokens`: mint an enrollment token (control-plane
/// only). Returns the plaintext token once plus its stored record.
async fn h_admin_tokens(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    Json(req): Json<proto::AdminTokenRequest>,
) -> Result<Json<serde_json::Value>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let mut svc = shared.svc.lock().await;
    let (token, record) = svc.create_enrollment_token(&req, now_unix()).map_err(err)?;
    Ok(Json(serde_json::json!({
        "token": token,
        "record": record,
    })))
}

/// `GET /admin/agents`: enrollment records (control-plane only).
async fn h_admin_agents(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
) -> Result<Json<Vec<pki::EnrollmentRecord>>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let svc = shared.svc.lock().await;
    Ok(Json(svc.list_agents()))
}

/// `POST /admin/agents/revoke`: revoke an agent (control-plane only).
async fn h_admin_revoke(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    Json(req): Json<proto::AdminRevokeRequest>,
) -> Result<Json<serde_json::Value>, Err> {
    if !is_control_plane(&shared, &peer) {
        return Err(forbidden());
    }
    let mut svc = shared.svc.lock().await;
    svc.revoke_agent(&req.agent_id)
        .map(|_| Json(serde_json::json!({ "ok": true })))
        .map_err(err)
}

// -- agent routes: identity comes only from the verified client-cert SAN --

async fn agent_identity(shared: &Shared, peer: &PeerSan) -> Result<pki::AgentIdentity, Err> {
    let svc = shared.svc.lock().await;
    svc.authenticate_client(peer.0.as_deref()).map_err(err)
}

async fn h_agent_inventory(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>, Err> {
    let id = agent_identity(&shared, &peer).await?;
    let v: serde_json::Value = serde_json::from_slice(&body).map_err(|_| bad_json())?;
    let mut svc = shared.svc.lock().await;
    svc.record_inventory(&id.agent_id, v)
        .map(|_| Json(serde_json::json!({ "ok": true })))
        .map_err(err)
}

async fn h_agent_result(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    Json(report): Json<JobResultReport>,
) -> Result<Json<serde_json::Value>, Err> {
    let id = agent_identity(&shared, &peer).await?;
    let mut svc = shared.svc.lock().await;
    svc.record_result(&id.agent_id, report)
        .map(|_| Json(serde_json::json!({ "ok": true })))
        .map_err(err)
}

async fn h_agent_audit(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    Json(u): Json<proto::AuditUpload>,
) -> Result<Json<serde_json::Value>, Err> {
    let id = agent_identity(&shared, &peer).await?;
    let mut svc = shared.svc.lock().await;
    match svc.record_audit(&id, u) {
        Ok(n) => Ok(Json(serde_json::json!({ "stored": n }))),
        Err(e) => Err(err(e)),
    }
}

async fn h_agent_module_report(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    Json(r): Json<proto::ModuleReport>,
) -> Result<Json<serde_json::Value>, Err> {
    let id = agent_identity(&shared, &peer).await?;
    let mut svc = shared.svc.lock().await;
    svc.record_module_report(&id.agent_id, &r)
        .map(|_| Json(serde_json::json!({ "ok": true })))
        .map_err(err)
}

async fn h_agent_renew(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
    Json(req): Json<RenewRequest>,
) -> ApiResult<proto::RenewResponse> {
    let mut svc = shared.svc.lock().await;
    svc.renew(peer.0.as_deref(), &req).map(Json).map_err(err)
}

async fn h_agent_jobs(
    State(shared): State<Shared>,
    Extension(peer): Extension<PeerSan>,
) -> Result<Json<proto::AgentJobs>, Err> {
    let id = agent_identity(&shared, &peer).await?;
    let svc = shared.svc.lock().await;
    Ok(Json(svc.jobs_response(&id)))
}
