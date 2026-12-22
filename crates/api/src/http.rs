//! Axum HTTP surface for the control plane (§12).
//!
//! This module wires the I/O-free domain logic in [`crate::service`] and the
//! typed tool registry in [`crate::mcp`] to the network. It deliberately keeps
//! identity extraction in one place so production can swap the lab header for
//! SSO/API-key verification without touching the job/approval state machine.
//!
//! **Lab-only identity header:** `x-safe-principal` carries a JSON
//! [`proto::Principal`]. It is accepted only when `ApiState.lab_auth` is true;
//! release deployments must set it to false and terminate authenticated
//! sessions/API keys in front of this router.

use crate::{ApiError, ApiService, JobRecord, Permission, ProposeRequest, ProposeResponse};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use proto::{ActionParams, Approval, Envelope, JobBody, Principal};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, RwLock};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    pub key_sha256: String,
    pub principal: Principal,
    pub tenants: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<Permission>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyRegistry {
    pub keys: Vec<ApiKey>,
}

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    pub jwks: Arc<RwLock<JwkSet>>,
    pub require_tenant_memberships: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct OidcClaims {
    preferred_username: String,
    tenant: String,
    tenants: Option<Vec<String>>,
    kind: Option<String>,
    #[serde(rename = "exp")]
    _exp: u64,
}

fn oidc_tenant_authorized(
    claims: &OidcClaims,
    tenant: &str,
    require_tenant_memberships: bool,
) -> bool {
    if claims.tenant != tenant {
        return false;
    }
    if !require_tenant_memberships {
        return true;
    }
    claims.tenants.as_ref().is_some_and(|memberships| {
        memberships
            .iter()
            .any(|membership| !membership.is_empty() && membership == tenant)
    })
}

impl ApiKeyRegistry {
    pub fn validate(&self) -> Result<(), String> {
        let mut hashes = std::collections::BTreeSet::new();
        for key in &self.keys {
            if key.key_sha256.len() != 64
                || !key
                    .key_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("API key sha256 must be 64 lowercase hexadecimal characters".into());
            }
            if !hashes.insert(key.key_sha256.as_str()) {
                return Err("API key registry contains duplicate key hashes".into());
            }
            if key.tenants.is_empty() || key.tenants.iter().any(|tenant| tenant.is_empty()) {
                return Err("API key tenants must be non-empty".into());
            }
            if key.permissions.iter().any(Permission::is_approval)
                && key.principal.kind != proto::PrincipalKind::Human
            {
                return Err("non-human API key principals cannot hold approval permissions".into());
            }
        }
        Ok(())
    }
}

/// Optional upstream for agent inventory snapshots and job dispatch. The
/// ingest service exposes these routes on its mTLS listener behind a
/// configured control-plane SPIFFE SAN; the API's client cert carries that
/// SAN. `None` disables the upstream (dispatch is skipped, inventory views
/// report unconfigured).
#[derive(Clone)]
pub struct IngestUpstream {
    /// Full URL of the ingest inventory endpoint (e.g.
    /// `https://ingest:9444/inventory`); `/dispatch` is derived by replacing
    /// the trailing `/inventory`.
    pub url: String,
    pub client: Client,
}

#[derive(Clone)]
pub struct ApiState {
    pub service: ApiService,
    /// Base URL of the separate signer service (`http://signer:8081` in lab).
    /// Production must use internal mTLS; this HTTP client is injected so the
    /// transport can be configured by the caller.
    pub signer: Arc<Client>,
    pub signer_url: String,
    /// Enable the lab-only principal header. Never enable in production.
    pub lab_auth: bool,
    pub api_keys: Option<ApiKeyRegistry>,
    pub oidc: Option<OidcConfig>,
    pub ingest_inventory: Option<IngestUpstream>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub tenant_id: String,
    pub agent_id: String,
    pub env: String,
    pub params: serde_json::Value,
    pub requested_by: Principal,
    #[serde(default)]
    pub on_behalf_of: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalChallenge {
    pub job_id: String,
    /// hex-encoded SHA-256 challenge passed to `navigator.credentials.get()`.
    pub challenge: String,
    /// The exact canonical JobBody the passkey will authorize, as an object.
    pub job_body: JobBody,
    /// base64 of the canonical JobBody bytes. The console MUST hash these
    /// exact bytes for its challenge check — re-serializing `job_body` in
    /// JS does not reproduce the signed bytes (§9.3).
    pub payload_b64: String,
    pub rp_id: Option<String>,
    pub origin: Option<String>,
    /// Registered authenticator credential IDs (base64url) the console must
    /// pin in `allowCredentials`. Empty means unregistered/discoverable flow.
    pub allow_credentials: Vec<AllowCredential>,
}

/// WebAuthn `PublicKeyCredentialDescriptor` for `allowCredentials`.
#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AllowCredential {
    #[serde(rename = "type")]
    pub cred_type: String,
    /// base64url credential ID.
    pub id: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    /// The job's environment is taken from the stored record server-side;
    /// clients must not (and cannot) supply it.
    pub assertions: Vec<Approval>,
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("api: {0}")]
    Api(#[from] ApiError),
    #[error("signer: {0}")]
    Signer(String),
    #[error("upstream: {0}")]
    Upstream(String),
    #[error("now_unavailable")]
    NowUnavailable,
}

impl axum::response::IntoResponse for HttpError {
    fn into_response(self) -> axum::response::Response {
        let status = match self {
            HttpError::Unauthorized => StatusCode::UNAUTHORIZED,
            HttpError::Api(ApiError::NotFound) => StatusCode::NOT_FOUND,
            HttpError::Api(ApiError::UnknownTool(_) | ApiError::InvalidParams(_)) => {
                StatusCode::BAD_REQUEST
            }
            HttpError::Api(ApiError::Rbac(_)) => StatusCode::FORBIDDEN,
            HttpError::Api(_) => StatusCode::BAD_REQUEST,
            HttpError::Signer(_) | HttpError::NowUnavailable | HttpError::Upstream(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        (
            status,
            Json(ErrorResponse {
                error: self.to_string(),
            }),
        )
            .into_response()
    }
}

/// Strict CSP for the approval console (§12.5): no inline script, no inline
/// style, same-origin assets only. `'wasm-unsafe-eval'` is required for
/// `WebAssembly.instantiate` under CSP3.
const CONSOLE_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

pub fn router(state: ApiState) -> Router {
    let app = Router::new()
        .route("/", get(console_index))
        .route("/console", get(console_index))
        .route("/healthz", get(|| async { "ok" }))
        .route("/mcp/tools", get(tools))
        .route("/mcp/tools/{name}", post(propose_tool))
        .route("/mcp/jobs/{id}", get(get_job))
        .route("/jobs/{id}", get(console_index))
        .route("/jobs/{id}/view", get(console_job))
        .route("/jobs/{id}/challenge", get(approval_challenge))
        .route("/jobs/{id}/approve", post(approve_job))
        .route("/console/app.js", get(console_app_js))
        .route("/console/app.css", get(console_app_css))
        .route("/console/webauthn", get(console_webauthn_config))
        .route("/console/attestation", post(console_attestation))
        // Operator read UI: server-rendered, no JavaScript (§12).
        .route("/ui", get(crate::ui::ui_index))
        .route("/ui/jobs", get(crate::ui::ui_jobs))
        .route("/ui/jobs/{id}", get(crate::ui::ui_job))
        .route("/ui/audit", get(crate::ui::ui_audit))
        .route("/ui/app.css", get(crate::ui::ui_css))
        // JSON read API for the UI (and a future SPA).
        .route("/api/jobs", get(crate::ui::api_jobs))
        .route("/api/jobs/{id}", get(crate::ui::api_job))
        .route("/api/audit", get(crate::ui::api_audit))
        .route("/api/vuln/status", get(crate::ui::api_vuln_status))
        .route("/api/policy", get(crate::ui::api_policy))
        .route("/api/inventory", get(crate::ui::api_inventory))
        // Admin paths (§8): proxied to ingest's mTLS control plane. RBAC:
        // TokensCreate for enrollment tokens, AgentsReset for agent
        // revocation/listing.
        .route("/api/admin/enrollment-tokens", post(admin_create_token))
        .route("/api/admin/agents", get(admin_agents))
        .route("/api/admin/agents/revoke", post(admin_revoke_agent))
        .route("/ui/inventory", get(crate::ui::ui_inventory))
        .route("/ui/inventory/{agent}", get(crate::ui::ui_inventory_agent))
        .route("/vuln/assess", post(vuln_assess))
        .route(
            "/vuln/seed",
            post(ingest_vuln_seed).layer(DefaultBodyLimit::max(crate::nvd::MAX_SEED_BYTES + 4096)),
        )
        .route(
            "/vuln/catalog",
            post(ingest_vuln_catalog)
                .layer(DefaultBodyLimit::max(crate::nvd::MAX_SEED_BYTES + 4096)),
        );
    #[cfg(feature = "console-wasm")]
    let app = app.route("/console/console.wasm", get(console_wasm));
    app.with_state(state)
}

async fn console_index() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, CONSOLE_CSP),
        ],
        Html(CONSOLE_HTML),
    )
}

const CONSOLE_HTML: &str = include_str!("../../console/index.html");
const CONSOLE_APP_JS: &str = include_str!("../../console/app.js");
const CONSOLE_APP_CSS: &str = include_str!("../../console/app.css");

#[cfg(feature = "console-wasm")]
const CONSOLE_WASM: &[u8] = include_bytes!("../../console/console.wasm");

async fn console_app_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        CONSOLE_APP_JS,
    )
}

async fn console_app_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        CONSOLE_APP_CSS,
    )
}

#[cfg(feature = "console-wasm")]
async fn console_wasm() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/wasm")],
        CONSOLE_WASM.to_vec(),
    )
}

/// RP configuration for the authenticator-registration ceremony (§12.5).
async fn console_webauthn_config(
    State(state): State<ApiState>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let (rp_id, origin) = state
        .service
        .webauthn_config()
        .unwrap_or_else(|| ("localhost".into(), String::new()));
    Ok(Json(serde_json::json!({
        "rp_id": rp_id,
        "origin": origin,
        "pubkey_algs": [-7, -8],
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationRequest {
    /// base64 of the raw `attestationObject` bytes from
    /// `AuthenticatorAttestationResponse`.
    pub attestation_object_b64: String,
}

/// Parse an attestation object and return the public credential record an
/// admin feeds to `keyctl approver-add`. Read-only: nothing is registered
/// here — the signed approver set remains the trust boundary (§6.3).
async fn console_attestation(
    State(state): State<ApiState>,
    Json(req): Json<AttestationRequest>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let bytes = proto::b64_decode(&req.attestation_object_b64)
        .map_err(|e| HttpError::Api(ApiError::BadRequest(e.to_string())))?;
    let att = crypto::parse_attestation_object(&bytes)
        .map_err(|e| HttpError::Api(ApiError::BadRequest(e.to_string())))?;
    let (rp_id, _) = state
        .service
        .webauthn_config()
        .unwrap_or_else(|| ("localhost".into(), String::new()));
    let rp_id_hash = hex::encode(crypto::sha256(rp_id.as_bytes()));
    Ok(Json(serde_json::json!({
        "credential_id": proto::b64url_encode(&att.credential_id),
        "alg": att.alg,
        "public_key": proto::b64_encode(&att.public_key),
        "rp_id_hash_hex": att.rp_id_hash_hex,
        "rp_id_hash_ok": att.rp_id_hash_hex == rp_id_hash,
        "rp_id": rp_id,
        "note": "verify rp_id_hash_ok, then register via `keyctl approver-add`",
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VulnAssessRequest {
    /// Package inventory to match against the loaded NVD seed (§12.3).
    pub packages: Vec<crate::vuln::Package>,
}

/// Server-side CVE matching: agent-returned inventory in, findings + patch
/// candidates out (§12.3). Requires an authenticated principal.
async fn vuln_assess(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<VulnAssessRequest>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let _ = principal(&headers, &state)?;
    let (findings, candidates) = state.service.assess_loaded(&req.packages)?;
    // Each candidate carries a ready-to-submit `apply_patch` tool call so a
    // client can go from assessment to a proposed (approval-gated) job without
    // re-deriving params (§12.2, §12.3).
    let proposals: Vec<serde_json::Value> = candidates
        .iter()
        .map(|c| {
            serde_json::json!({
                "tool": "apply_patch",
                "params": c.apply_params(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "findings": findings,
        "candidates": candidates,
        "proposals": proposals,
    })))
}

/// Ingest a replacement NVD seed (§12.3). The body is the seed JSON document
/// itself; it is size-capped, parsed and validated before it replaces the
/// loaded seed. Requires `vuln_data.edit`.
async fn ingest_vuln_seed(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, HttpError> {
    let p = principal(&headers, &state)?;
    state.service.authorize(&p, &Permission::VulnDataEdit)?;
    let seed = crate::NvdSeed::from_json(&body)
        .map_err(|e| HttpError::Api(ApiError::BadRequest(e.to_string())))?;
    let version = seed.version;
    let cves = seed.cves.len();
    state.service.set_seed(seed);
    Ok(Json(serde_json::json!({
        "version": version,
        "cves": cves,
    })))
}

/// Ingest a replacement patch catalog (§12.3). Same validation and RBAC as
/// [`ingest_vuln_seed`].
async fn ingest_vuln_catalog(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, HttpError> {
    let p = principal(&headers, &state)?;
    state.service.authorize(&p, &Permission::VulnDataEdit)?;
    let catalog = crate::PatchCatalog::from_json(&body)
        .map_err(|e| HttpError::Api(ApiError::BadRequest(e.to_string())))?;
    let version = catalog.version;
    let patches = catalog.patches.len();
    state.service.set_catalog(catalog);
    Ok(Json(serde_json::json!({
        "version": version,
        "patches": patches,
    })))
}

fn header_tenant(headers: &HeaderMap) -> Result<String, HttpError> {
    headers
        .get("x-safe-tenant")
        .ok_or(HttpError::Unauthorized)?
        .to_str()
        .map(str::to_string)
        .map_err(|_| HttpError::Unauthorized)
}

fn authenticated_context(
    headers: &HeaderMap,
    state: &ApiState,
) -> Result<(Principal, String), HttpError> {
    if state.lab_auth {
        let tenant = header_tenant(headers)?;
        let raw = headers
            .get("x-safe-principal")
            .ok_or(HttpError::Unauthorized)?
            .to_str()
            .map_err(|_| HttpError::Unauthorized)?;
        let principal = serde_json::from_str(raw).map_err(|_| HttpError::Unauthorized)?;
        return Ok((principal, tenant));
    }

    let bearer = || {
        headers
            .get(header::AUTHORIZATION)
            .ok_or(HttpError::Unauthorized)?
            .to_str()
            .map_err(|_| HttpError::Unauthorized)?
            .strip_prefix("Bearer ")
            .ok_or(HttpError::Unauthorized)
    };

    if let Some(oidc) = &state.oidc {
        let token = bearer()?;
        let header = decode_header(token).map_err(|_| HttpError::Unauthorized)?;
        let kid = header.kid.ok_or(HttpError::Unauthorized)?;
        if matches!(
            header.alg,
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
        ) {
            return Err(HttpError::Unauthorized);
        }
        let jwks = oidc.jwks.read().map_err(|_| HttpError::Unauthorized)?;
        let jwk = jwks.find(&kid).ok_or(HttpError::Unauthorized)?;
        if jwk
            .common
            .key_algorithm
            .map(|algorithm| format!("{algorithm:?}") != format!("{:?}", header.alg))
            .unwrap_or(false)
        {
            return Err(HttpError::Unauthorized);
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| HttpError::Unauthorized)?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&oidc.issuer]);
        validation.set_audience(&[&oidc.audience]);
        let claims = decode::<OidcClaims>(token, &key, &validation)
            .map_err(|_| HttpError::Unauthorized)?
            .claims;
        let tenant = header_tenant(headers)?;
        if !oidc_tenant_authorized(&claims, &tenant, oidc.require_tenant_memberships) {
            return Err(HttpError::Unauthorized);
        }
        let principal_id = claims.preferred_username;
        let kind = match claims.kind.as_deref().unwrap_or("ai_agent") {
            "human" => proto::PrincipalKind::Human,
            "ai_agent" => proto::PrincipalKind::AiAgent,
            "system" => proto::PrincipalKind::System,
            _ => return Err(HttpError::Unauthorized),
        };
        return Ok((
            Principal {
                kind,
                id: principal_id,
            },
            tenant,
        ));
    }

    let registry = state.api_keys.as_ref().ok_or(HttpError::Unauthorized)?;
    let api_key = bearer()?;
    let digest = Sha256::digest(api_key.as_bytes());
    let digest_hex = hex::encode(digest);
    let tenant = header_tenant(headers)?;
    for entry in &registry.keys {
        let key_match = entry
            .key_sha256
            .as_bytes()
            .ct_eq(digest_hex.as_bytes())
            .into();
        if key_match && entry.tenants.iter().any(|t| t == &tenant) {
            return Ok((entry.principal.clone(), tenant));
        }
    }
    Err(HttpError::Unauthorized)
}

fn principal(headers: &HeaderMap, state: &ApiState) -> Result<Principal, HttpError> {
    Ok(authenticated_context(headers, state)?.0)
}

/// Identity for browser-facing endpoints (`/ui`, `/api`). Header/Bearer auth
/// is tried first; when `lab_auth` is enabled, `?principal=<json>&tenant_id=<t>`
/// query params are accepted as a fallback because browsers cannot set
/// headers on navigation. The fallback exists only in lab mode — production
/// identity always arrives via the authenticating proxy.
pub(crate) fn browser_context(
    headers: &HeaderMap,
    state: &ApiState,
    params: &std::collections::BTreeMap<String, String>,
) -> Result<(Principal, String), HttpError> {
    match authenticated_context(headers, state) {
        Ok(ctx) => Ok(ctx),
        Err(HttpError::Unauthorized) if state.lab_auth => {
            let tenant = params.get("tenant_id").ok_or(HttpError::Unauthorized)?;
            let raw = params.get("principal").ok_or(HttpError::Unauthorized)?;
            let principal: Principal =
                serde_json::from_str(raw).map_err(|_| HttpError::Unauthorized)?;
            Ok((principal, tenant.clone()))
        }
        Err(e) => Err(e),
    }
}

fn tenant(headers: &HeaderMap, state: &ApiState) -> Result<String, HttpError> {
    Ok(authenticated_context(headers, state)?.1)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn tools() -> Json<Vec<crate::ToolSpec>> {
    Json(crate::mcp::tools())
}

async fn propose_tool(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(call): Json<ToolCall>,
) -> Result<Json<ProposeResponse>, HttpError> {
    // Identity comes from the authenticated context, never from the JSON body.
    let requested_by = principal(&headers, &state)?;
    let authenticated_tenant = tenant(&headers, &state)?;
    if authenticated_tenant != call.tenant_id {
        return Err(HttpError::Api(ApiError::BadRequest(
            "authenticated tenant does not match request tenant".into(),
        )));
    }
    let resp = state
        .service
        .propose(
            &name,
            ProposeRequest {
                tenant_id: call.tenant_id,
                agent_id: call.agent_id,
                env: call.env,
                params: call.params,
                requested_by,
                on_behalf_of: call.on_behalf_of,
            },
            now(),
        )
        .await?;
    if resp.state == crate::jobs::JobState::Approved {
        let body = state.service.prepare_read_only(&resp.job_id, now()).await?;
        let envelope = sign_via_signer(&state, &body, &[]).await?;
        state
            .service
            .mark_read_only_approved(&resp.job_id, envelope.clone(), now())
            .await?;
        dispatch_via_ingest(&state, &body.agent_id, envelope).await?;
        let rec = state.service.mark_dispatched(&resp.job_id, now()).await?;
        return Ok(Json(ProposeResponse {
            job_id: rec.id,
            state: rec.state,
            console_url: rec.console_url,
        }));
    }
    Ok(Json(resp))
}

async fn get_job(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
) -> Result<Json<JobRecord>, HttpError> {
    let _ = principal(&headers, &state)?;
    let tenant_id = params
        .get("tenant_id")
        .ok_or(HttpError::Api(ApiError::BadRequest(
            "tenant_id is required".into(),
        )))?;
    if tenant(&headers, &state)? != *tenant_id {
        return Err(HttpError::Api(ApiError::BadRequest(
            "authenticated tenant does not match request tenant".into(),
        )));
    }
    let rec = state
        .service
        .get_job_for_tenant(&id, tenant_id)
        .await?
        .ok_or(HttpError::Api(ApiError::NotFound))?;
    Ok(Json(rec))
}

/// Decoded job view for the approval console. Shows the exact JobBody bytes
/// the approver's authenticator will sign (§12.5).
async fn console_job(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
) -> Result<Json<serde_json::Value>, HttpError> {
    // The approval console is a browser surface: identity comes from the
    // authenticated context (headers/Bearer, or the lab-only query fallback),
    // never from an unauthenticated `tenant_id` parameter alone.
    let (_principal, tenant_id) = browser_context(&headers, &state, &params)?;
    let rec = state
        .service
        .get_job_for_tenant(&id, &tenant_id)
        .await?
        .ok_or(HttpError::Api(ApiError::NotFound))?;
    let mut view = serde_json::json!({
        "job_id": rec.id,
        "tenant_id": rec.tenant_id,
        "agent_id": rec.agent_id,
        "action": rec.action.as_str(),
        "params": rec.params,
        "requested_by": rec.requested_by,
        "on_behalf_of": rec.on_behalf_of,
        "state": rec.state.as_str(),
        "approvals": rec.approvals,
    });
    if let Some(envelope) = rec.envelope {
        // `envelope.payload` is already base64 of the canonical JobBody bytes —
        // hand it to the console verbatim so it signs/displays exact bytes.
        view["payload_b64"] = serde_json::Value::String(envelope.payload.clone());
        let payload = envelope
            .payload_bytes()
            .map_err(|e| HttpError::Api(ApiError::BadRequest(e.to_string())))?;
        let body: JobBody = serde_json::from_slice(&payload)
            .map_err(|e| HttpError::Api(ApiError::BadRequest(e.to_string())))?;
        view["job_body"] = serde_json::to_value(body)
            .map_err(|e| HttpError::Api(ApiError::BadRequest(e.to_string())))?;
        view["approval_challenge"] =
            serde_json::Value::String(hex::encode(proto::approval_challenge(&payload)));
    }
    Ok(Json(view))
}

/// Produce the challenge for an approver. The console must display `job_body`
/// and call `navigator.credentials.get()` with `challenge` (§12.5).
async fn approval_challenge(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
) -> Result<Json<ApprovalChallenge>, HttpError> {
    let (_principal, tenant_id) = browser_context(&headers, &state, &params)?;
    let rec = state
        .service
        .get_job_for_tenant(&id, &tenant_id)
        .await?
        .ok_or(HttpError::Api(ApiError::NotFound))?;
    // Server time only: a caller-supplied `now` could mint an already-expired
    // (or far-future) JobBody for the authenticator to sign.
    let (body, challenge) = state.service.prepare_approval(&id, now()).await?;
    let (rp_id, origin) = match state.service.webauthn_config() {
        Some(cfg) => (Some(cfg.0), Some(cfg.1)),
        None => (None, None),
    };
    let allow_credentials = state
        .service
        .allow_credentials(rec.action, &rec.env)
        .into_iter()
        .map(|id| AllowCredential {
            cred_type: "public-key".into(),
            id,
        })
        .collect();
    Ok(Json(ApprovalChallenge {
        job_id: id,
        challenge,
        job_body: body.clone(),
        payload_b64: proto::b64_encode(&body.canonical_bytes()),
        rp_id,
        origin,
        allow_credentials,
    }))
}

async fn approve_job(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
    Json(req): Json<ApproveRequest>,
) -> Result<Json<JobRecord>, HttpError> {
    let (_principal, tenant_id) = browser_context(&headers, &state, &params)?;
    let _ = state
        .service
        .get_job_for_tenant(&id, &tenant_id)
        .await?
        .ok_or(HttpError::Api(ApiError::NotFound))?;
    // env is taken from the stored job record inside approve_with_assertions;
    // the request carries only the WebAuthn assertions.
    let (body, approvals) = state
        .service
        .approve_with_assertions(&id, now(), &req.assertions)
        .await?;
    let envelope = sign_via_signer(&state, &body, &approvals).await?;
    let rec = state
        .service
        .mark_approved_with_approvals(&id, envelope, approvals, now())
        .await?;
    dispatch_via_ingest(
        &state,
        &rec.agent_id,
        rec.envelope
            .clone()
            .ok_or(HttpError::Upstream("approved job missing envelope".into()))?,
    )
    .await?;
    let dispatched = state.service.mark_dispatched(&id, now()).await?;
    Ok(Json(dispatched))
}

/// Ask the separate signer process to sign the exact canonical payload bytes.
/// The signer never decides approvals; the agent verifies the human assertions
/// again regardless of this service's decision.
async fn sign_via_signer(
    state: &ApiState,
    body: &JobBody,
    approvals: &[Approval],
) -> Result<Envelope, HttpError> {
    let request = serde_json::json!({ "body": body, "approvals": approvals });
    let url = format!("{}/sign", state.signer_url.trim_end_matches('/'));
    let resp = state
        .signer
        .post(url)
        .json(&request)
        .send()
        .await
        .map_err(|e| HttpError::Signer(e.to_string()))?;
    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(HttpError::Signer(text));
    }
    resp.json::<Envelope>()
        .await
        .map_err(|e| HttpError::Signer(e.to_string()))
}

async fn dispatch_via_ingest(
    state: &ApiState,
    agent_id: &str,
    envelope: Envelope,
) -> Result<(), HttpError> {
    let Some(upstream) = state.ingest_inventory.as_ref() else {
        return Ok(());
    };
    let dispatch_url = if let Some(prefix) = upstream.url.strip_suffix("/inventory") {
        format!("{prefix}/dispatch")
    } else {
        return Err(HttpError::Upstream(
            "ingest inventory URL must end in /inventory".into(),
        ));
    };
    let response = upstream
        .client
        .post(dispatch_url)
        .json(&proto::DispatchRequest {
            agent_id: agent_id.to_string(),
            envelope,
        })
        .send()
        .await
        .map_err(|e| HttpError::Upstream(e.to_string()))?;
    if !response.status().is_success() {
        let text = response.text().await.unwrap_or_default();
        return Err(HttpError::Upstream(format!("dispatch failed: {}", text)));
    }
    Ok(())
}

// -- admin: enrollment tokens + agent revocation, proxied to ingest's
// mTLS control-plane listener (same channel as /dispatch). --

/// Base URL of ingest's mTLS listener, derived from the inventory upstream.
fn ingest_admin_base(state: &ApiState) -> Result<String, HttpError> {
    let up = state
        .ingest_inventory
        .as_ref()
        .ok_or_else(|| HttpError::Upstream("ingest upstream not configured".into()))?;
    up.url
        .strip_suffix("/inventory")
        .map(str::to_string)
        .ok_or_else(|| HttpError::Upstream("ingest inventory URL must end in /inventory".into()))
}

async fn ingest_admin(
    state: &ApiState,
    method: reqwest::Method,
    path: &str,
    body: Option<&impl Serialize>,
) -> Result<serde_json::Value, HttpError> {
    let base = ingest_admin_base(state)?;
    let up = state.ingest_inventory.as_ref().expect("checked above");
    let mut req = up.client.request(method, format!("{base}{path}"));
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| HttpError::Upstream(e.to_string()))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(HttpError::Upstream(format!(
            "ingest {path}: {status} {text}"
        )));
    }
    serde_json::from_str(&text).map_err(|e| HttpError::Upstream(e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminTokenBody {
    tenant_id: String,
    env: String,
    #[serde(default = "default_max_uses")]
    max_uses: u32,
    #[serde(default = "default_ttl_secs")]
    ttl_secs: i64,
}

fn default_max_uses() -> u32 {
    1
}
fn default_ttl_secs() -> i64 {
    24 * 3600
}

/// `POST /api/admin/enrollment-tokens` — mint an enrollment token. Requires
/// `TokensCreate`; the token's tenant must match the caller's tenant scope.
/// The plaintext token is returned once in the response.
async fn admin_create_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
    Json(body): Json<AdminTokenBody>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let (p, tenant) = browser_context(&headers, &state, &params)?;
    state.service.authorize(&p, &Permission::TokensCreate)?;
    if body.tenant_id != tenant {
        return Err(HttpError::Api(ApiError::Rbac(crate::RbacError::Denied)));
    }
    let req = proto::AdminTokenRequest {
        tenant_id: body.tenant_id,
        env: body.env,
        max_uses: body.max_uses,
        ttl_secs: body.ttl_secs,
        created_by: p.id,
    };
    let out = ingest_admin(
        &state,
        reqwest::Method::POST,
        "/admin/enrollment-tokens",
        Some(&req),
    )
    .await?;
    Ok(Json(out))
}

/// `GET /api/admin/agents` — enrolled agent records (no secrets).
async fn admin_agents(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let (p, _tenant) = browser_context(&headers, &state, &params)?;
    state.service.authorize(&p, &Permission::AgentsReset)?;
    let out = ingest_admin(&state, reqwest::Method::GET, "/admin/agents", None::<&()>).await?;
    Ok(Json(out))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminRevokeBody {
    agent_id: String,
}

/// `POST /api/admin/agents/revoke` — revoke an agent (§8 kill switch).
/// Requires `AgentsReset`.
async fn admin_revoke_agent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
    Json(body): Json<AdminRevokeBody>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let (p, _tenant) = browser_context(&headers, &state, &params)?;
    state.service.authorize(&p, &Permission::AgentsReset)?;
    let req = proto::AdminRevokeRequest {
        agent_id: body.agent_id,
    };
    let out = ingest_admin(
        &state,
        reqwest::Method::POST,
        "/admin/agents/revoke",
        Some(&req),
    )
    .await?;
    Ok(Json(out))
}

/// Expose the typed parameter shape for read-only tools in the catalog.
pub fn tool_param_schema(name: &str) -> Option<serde_json::Value> {
    crate::mcp::find(name).map(|t| t.input_schema)
}

/// Convenience helper for callers that need to build a typed param value.
pub fn parse_params(
    action: proto::Action,
    value: serde_json::Value,
) -> Result<ActionParams, String> {
    ActionParams::from_value(action, value).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{HeaderName, Request};
    use proto::{Action, PrincipalKind};
    use serde_json::json;
    use tower::ServiceExt;

    fn oidc_claims(tenant: &str, tenants: Option<Vec<String>>) -> OidcClaims {
        OidcClaims {
            preferred_username: "alice".into(),
            tenant: tenant.into(),
            tenants,
            kind: Some("human".into()),
            _exp: 0,
        }
    }

    #[test]
    fn oidc_tenant_memberships_are_authoritative_when_required() {
        let claims = oidc_claims("tenant-a", Some(vec!["tenant-a".into(), "tenant-b".into()]));
        assert!(oidc_tenant_authorized(&claims, "tenant-a", true));
        assert!(!oidc_tenant_authorized(&claims, "tenant-b", true));

        let no_memberships = oidc_claims("tenant-a", None);
        assert!(!oidc_tenant_authorized(&no_memberships, "tenant-a", true));
        assert!(oidc_tenant_authorized(&no_memberships, "tenant-a", false));
    }

    async fn state(signer_url: &str) -> ApiState {
        let svc = ApiService::new("https://console.example", 1, 1);
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        svc.grant(ai, crate::Permission::Propose(Action::RestartService))
            .await
            .unwrap();
        ApiState {
            service: svc,
            signer: Arc::new(Client::new()),
            signer_url: signer_url.into(),
            lab_auth: true,
            api_keys: None,
            oidc: None,
            ingest_inventory: None,
        }
    }

    async fn get(
        app: &Router,
        uri: &str,
        principal: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder().uri(uri);
        if let Some(p) = principal {
            req = req.header("x-safe-principal", p);
            let tenant_id = uri
                .split('?')
                .nth(1)
                .and_then(|q| {
                    q.split('&')
                        .find_map(|part| part.strip_prefix("tenant_id="))
                })
                .unwrap_or("t1");
            req = req.header("x-safe-tenant", tenant_id);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let value = serde_json::from_slice(&body).unwrap_or(json!(null));
        (status, value)
    }

    async fn post(
        app: &Router,
        uri: &str,
        principal: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(p) = principal {
            req = req.header("x-safe-principal", p);
            req = req.header("x-safe-tenant", "t1");
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let value = serde_json::from_slice(&bytes)
            .map_err(|e| {
                format!(
                    "post {uri}: {status} body={:?} ({e})",
                    String::from_utf8_lossy(&bytes)
                )
            })
            .unwrap();
        (status, value)
    }

    fn ai_header() -> String {
        json!({"kind": "ai_agent", "id": "ai-1"}).to_string()
    }

    #[test]
    fn api_key_auth_binds_principal_and_tenant() {
        let key = "test-api-key";
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        let state = ApiState {
            service: ApiService::new("https://console.example", 1, 1),
            signer: Arc::new(Client::new()),
            signer_url: "http://127.0.0.1:1".into(),
            lab_auth: false,
            api_keys: Some(ApiKeyRegistry {
                keys: vec![ApiKey {
                    key_sha256: digest,
                    principal: Principal {
                        kind: PrincipalKind::AiAgent,
                        id: "ai-api".into(),
                    },
                    tenants: vec!["tenant-a".into()],
                    permissions: Vec::new(),
                }],
            }),
            oidc: None,
            ingest_inventory: None,
        };
        let headers = HeaderMap::from_iter([
            (
                header::AUTHORIZATION,
                "Bearer test-api-key".parse().unwrap(),
            ),
            (
                HeaderName::from_static("x-safe-tenant"),
                "tenant-a".parse().unwrap(),
            ),
        ]);
        let (principal, tenant) = authenticated_context(&headers, &state).unwrap();
        assert_eq!(principal.id, "ai-api");
        assert_eq!(tenant, "tenant-a");

        let wrong_tenant = HeaderMap::from_iter([
            (
                header::AUTHORIZATION,
                "Bearer test-api-key".parse().unwrap(),
            ),
            (
                HeaderName::from_static("x-safe-tenant"),
                "tenant-b".parse().unwrap(),
            ),
        ]);
        assert!(authenticated_context(&wrong_tenant, &state).is_err());
    }

    #[tokio::test]
    async fn health_and_tool_catalog_are_public() {
        let app = router(state("http://127.0.0.1:1").await);
        let (status, body) = get(&app, "/healthz", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!(null)); // plain-text body

        let (status, body) = get(&app, "/mcp/tools", None).await;
        assert_eq!(status, StatusCode::OK);
        let tools = body.as_array().unwrap();
        assert_eq!(tools.len(), 9);
        assert!(tools.iter().any(|t| t["name"] == "diagnose_host"));
        assert_eq!(
            tools.iter().find(|t| t["name"] == "fetch_file").unwrap()["input_schema"]
                ["additionalProperties"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn propose_requires_authenticated_principal() {
        let app = router(state("http://127.0.0.1:1").await);
        let call = json!({
            "tenant_id": "t1", "agent_id": "a1", "env": "prod",
            "params": {"name": "nginx"}, "requested_by": {"kind": "ai_agent", "id": "spoof"}
        });
        let (status, _) = post(&app, "/mcp/tools/restart_service", None, call.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, body) =
            post(&app, "/mcp/tools/restart_service", Some(&ai_header()), call).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["state"], "awaiting_approval");
        let job_id = body["job_id"].as_str().unwrap();

        let (status, rec) = get(
            &app,
            &format!("/mcp/jobs/{job_id}?tenant_id=t1"),
            Some(&ai_header()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rec["requested_by"]["id"], "ai-1");
        // The spoofed principal from the JSON body was ignored.
        assert_ne!(rec["requested_by"]["id"], "spoof");

        let (status, _) = get(
            &app,
            &format!("/mcp/jobs/{job_id}?tenant_id=other"),
            Some(&ai_header()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn console_served_with_strict_csp_and_external_assets() {
        let app = router(state("http://127.0.0.1:1").await);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/console")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        let html = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let html = String::from_utf8_lossy(&html);
        // §12.5: no inline script — the page must reference external assets.
        assert!(!html.contains("<script>"));
        assert!(html.contains("/console/app.js"));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/console/app.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/javascript; charset=utf-8"
        );
    }

    #[tokio::test]
    async fn lab_auth_can_be_disabled() {
        let mut st = state("http://127.0.0.1:1").await;
        st.lab_auth = false;
        let app = router(st);
        let call = json!({
            "tenant_id": "t1", "agent_id": "a1", "env": "prod",
            "params": {}, "requested_by": {"kind": "ai_agent", "id": "ai-1"}
        });
        let (status, _) = post(&app, "/mcp/tools/inventory", Some(&ai_header()), call).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn console_view_shows_decoded_body_fields() {
        let st = state("http://127.0.0.1:1").await;
        let app = router(st);
        let call = json!({
            "tenant_id": "t1", "agent_id": "a1", "env": "prod",
            "params": {"name": "nginx"}, "requested_by": {"kind": "ai_agent", "id": "ai-1"}
        });
        let (status, body) =
            post(&app, "/mcp/tools/restart_service", Some(&ai_header()), call).await;
        assert_eq!(status, StatusCode::OK, "body={body}");
        let uri = format!(
            "/jobs/{}/view?tenant_id=t1",
            body["job_id"].as_str().unwrap()
        );
        // Unauthenticated callers are refused; the console routes require an
        // authenticated principal (headers here; query fallback only in lab).
        let (status, _) = get(&app, &uri, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, view) = get(&app, &uri, Some(r#"{"kind":"human","id":"alice"}"#)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(view["action"], "restart_service");
        assert_eq!(view["agent_id"], "a1");
        assert_eq!(view["state"], "awaiting_approval");
        // No envelope yet, so no signed challenge is offered.
        assert!(view["approval_challenge"].is_null());
    }

    #[tokio::test]
    async fn unknown_tool_is_bad_request() {
        let app = router(state("http://127.0.0.1:1").await);
        let call = json!({
            "tenant_id": "t1", "agent_id": "a1", "env": "prod",
            "params": {}, "requested_by": {"kind": "ai_agent", "id": "ai-1"}
        });
        let (status, _) = post(&app, "/mcp/tools/rm_rf", Some(&ai_header()), call).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn vuln_assess_requires_principal_and_loaded_data() {
        let app = router(state("http://127.0.0.1:1").await);
        let body = json!({"packages": [{"name": "openssl", "version": "3.0.1"}]});

        // No principal -> 401.
        let (status, _) = post(&app, "/vuln/assess", None, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Authenticated but no seed/catalog configured -> 400.
        let (status, resp) = post(&app, "/vuln/assess", Some(&ai_header()), body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(resp["error"].as_str().unwrap().contains("vuln data"));

        // With seed+catalog loaded -> findings and candidates.
        let svc = ApiService::new("https://console.example", 1, 1);
        let seed = crate::NvdSeed::from_json(include_bytes!("../testdata/nvd_seed.json")).unwrap();
        let catalog =
            crate::PatchCatalog::from_json(include_bytes!("../testdata/patch_catalog.json"))
                .unwrap();
        svc.set_vuln_data(seed, catalog);
        let app = router(ApiState {
            service: svc,
            signer: Arc::new(Client::new()),
            signer_url: "http://127.0.0.1:1".into(),
            lab_auth: true,
            api_keys: None,
            oidc: None,
            ingest_inventory: None,
        });
        let (status, resp) = post(&app, "/vuln/assess", Some(&ai_header()), body).await;
        assert_eq!(status, StatusCode::OK, "body={resp}");
        let findings = resp["findings"].as_array().unwrap();
        assert!(findings.iter().any(|f| f["cve_id"] == "CVE-2024-0001"));
        assert!(!resp["candidates"].as_array().unwrap().is_empty());
        // Every candidate ships a ready-to-submit apply_patch proposal.
        let proposals = resp["proposals"].as_array().unwrap();
        assert_eq!(
            proposals.len(),
            resp["candidates"].as_array().unwrap().len()
        );
        assert!(proposals.iter().all(|p| p["tool"] == "apply_patch"));
        assert!(proposals
            .iter()
            .all(|p| p["params"]["cve_id"].is_string() && p["params"]["packages"].is_array()));
    }

    fn admin_header() -> String {
        json!({"kind": "human", "id": "admin"}).to_string()
    }

    async fn vuln_state() -> ApiState {
        let svc = ApiService::new("https://console.example", 1, 1);
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        let admin = Principal {
            kind: PrincipalKind::Human,
            id: "admin".into(),
        };
        svc.grant(ai, Permission::Propose(Action::ApplyPatch))
            .await
            .unwrap();
        svc.grant(admin.clone(), Permission::VulnDataEdit)
            .await
            .unwrap();
        ApiState {
            service: svc,
            signer: Arc::new(Client::new()),
            signer_url: "http://127.0.0.1:1".into(),
            lab_auth: true,
            api_keys: None,
            oidc: None,
            ingest_inventory: None,
        }
    }

    fn seed_json() -> serde_json::Value {
        serde_json::from_slice(include_bytes!("../testdata/nvd_seed.json")).unwrap()
    }

    fn catalog_json() -> serde_json::Value {
        serde_json::from_slice(include_bytes!("../testdata/patch_catalog.json")).unwrap()
    }

    #[tokio::test]
    async fn vuln_ingest_requires_permission_and_validates() {
        let app = router(vuln_state().await);
        let seed = seed_json();
        let catalog = catalog_json();

        // Unauthenticated -> 401.
        let (status, _) = post(&app, "/vuln/seed", None, seed.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Authenticated but lacking vuln_data.edit -> 403.
        let (status, _) = post(&app, "/vuln/seed", Some(&ai_header()), seed.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = post(&app, "/vuln/catalog", Some(&ai_header()), catalog.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Invalid documents -> 400, nothing loaded.
        let bad = json!({"version": 0, "cves": []});
        let (status, _) = post(&app, "/vuln/seed", Some(&admin_header()), bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Authorized uploads succeed and hot-swap the loaded data.
        let (status, resp) = post(&app, "/vuln/seed", Some(&admin_header()), seed).await;
        assert_eq!(status, StatusCode::OK, "body={resp}");
        assert!(resp["cves"].as_u64().unwrap() > 0);
        let (status, resp) = post(&app, "/vuln/catalog", Some(&admin_header()), catalog).await;
        assert_eq!(status, StatusCode::OK, "body={resp}");
        assert!(resp["patches"].as_u64().unwrap() > 0);

        // Assessment works without a restart because the service state was
        // swapped in place.
        let body = json!({"packages": [{"name": "openssl", "version": "3.0.2"}]});
        let (status, resp) = post(&app, "/vuln/assess", Some(&ai_header()), body).await;
        assert_eq!(status, StatusCode::OK, "body={resp}");
        assert!(!resp["findings"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn vuln_assess_to_apply_patch_proposal_flow() {
        let app = router(vuln_state().await);
        let (status, _) = post(&app, "/vuln/seed", Some(&admin_header()), seed_json()).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = post(&app, "/vuln/catalog", Some(&admin_header()), catalog_json()).await;
        assert_eq!(status, StatusCode::OK);

        // 1. Assess an inventory -> findings + candidates + proposals.
        let inventory = json!({
            "packages": [
                {"name": "openssl", "version": "3.0.2"},
                {"name": "bash", "version": "5.2.15"}
            ]
        });
        let (status, resp) = post(&app, "/vuln/assess", Some(&ai_header()), inventory).await;
        assert_eq!(status, StatusCode::OK, "body={resp}");
        let proposal = resp["proposals"][0].clone();
        assert_eq!(proposal["tool"], "apply_patch");

        // 2. Submit the proposal params to the mutating tool -> awaiting
        //    approval (never auto-approved).
        let call = json!({
            "tenant_id": "t1",
            "agent_id": "a1",
            "env": "prod",
            "params": proposal["params"],
            "requested_by": {"kind": "ai_agent", "id": "spoofed"}
        });
        let (status, body) = post(&app, "/mcp/tools/apply_patch", Some(&ai_header()), call).await;
        assert_eq!(status, StatusCode::OK, "body={body}");
        assert_eq!(body["state"], "awaiting_approval");

        // 3. The job is retrievable and attributed to the authenticated
        //    principal, not the spoofed body value.
        let job_id = body["job_id"].as_str().unwrap();
        let (status, rec) = get(
            &app,
            &format!("/mcp/jobs/{job_id}?tenant_id=t1"),
            Some(&ai_header()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rec["action"], "apply_patch");
        assert_eq!(rec["requested_by"]["id"], "ai-1");
    }

    // ---- Operator UI / JSON read API (§12) ----

    async fn ui_state() -> ApiState {
        let svc = ApiService::new("https://console.example", 7, 9);
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        let admin = Principal {
            kind: PrincipalKind::Human,
            id: "admin".into(),
        };
        svc.grant(ai, crate::Permission::Propose(Action::RestartService))
            .await
            .unwrap();
        svc.grant(admin.clone(), crate::Permission::AuditRead)
            .await
            .unwrap();
        ApiState {
            service: svc,
            signer: Arc::new(Client::new()),
            signer_url: "http://127.0.0.1:1".into(),
            lab_auth: true,
            api_keys: None,
            oidc: None,
            ingest_inventory: None,
        }
    }

    async fn get_html(app: &Router, uri: &str) -> (StatusCode, String) {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).to_string())
    }

    /// Percent-encode a JSON principal for use as a `?principal=` query param.
    fn qprincipal(p: &Principal) -> String {
        serde_json::to_string(p)
            .unwrap()
            .replace('%', "%25")
            .replace('{', "%7B")
            .replace('}', "%7D")
            .replace('"', "%22")
            .replace(':', "%3A")
            .replace(',', "%2C")
    }

    async fn propose_job(app: &Router) -> String {
        let call = json!({
            "tenant_id": "t1", "agent_id": "a1", "env": "prod",
            "params": {"name": "nginx"}, "requested_by": {"kind": "ai_agent", "id": "ai-1"}
        });
        let (status, body) =
            post(app, "/mcp/tools/restart_service", Some(&ai_header()), call).await;
        assert_eq!(status, StatusCode::OK, "body={body}");
        body["job_id"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn ui_jobs_lists_tenant_jobs_with_strict_csp() {
        let app = router(ui_state().await);
        let job_id = propose_job(&app).await;

        // No identity at all -> 401.
        let (status, _) = get_html(&app, "/ui/jobs?tenant_id=t1").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Lab query-param principal (browser navigation cannot set headers).
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        let uri = format!("/ui/jobs?tenant_id=t1&principal={}", qprincipal(&ai));
        let (status, html) = get_html(&app, &uri).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("restart_service"));
        assert!(html.contains(&job_id[..12]));
        assert!(html.contains("awaiting_approval"));

        // Detail page links into the approval ceremony.
        let detail_uri = format!(
            "/ui/jobs/{job_id}?tenant_id=t1&principal={}",
            qprincipal(&ai)
        );
        let (status, html) = get_html(&app, &detail_uri).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!("/jobs/{job_id}?tenant_id=t1")));

        // CSP: no scripts on operator pages.
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("script-src 'none'") || csp.contains("default-src 'none'"));
        assert!(!csp.contains("wasm-unsafe-eval"));
    }

    #[tokio::test]
    async fn ui_audit_requires_audit_read_permission() {
        let app = router(ui_state().await);
        propose_job(&app).await;

        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        let ai_uri = format!("/ui/audit?tenant_id=t1&principal={}", qprincipal(&ai));
        let (status, _) = get_html(&app, &ai_uri).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let admin = Principal {
            kind: PrincipalKind::Human,
            id: "admin".into(),
        };
        let admin_uri = format!("/ui/audit?tenant_id=t1&principal={}", qprincipal(&admin));
        let (status, html) = get_html(&app, &admin_uri).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("proposed"));
        assert!(html.contains("restart_service"));
    }

    #[tokio::test]
    async fn api_read_endpoints_return_tenant_scoped_json() {
        let app = router(ui_state().await);
        let job_id = propose_job(&app).await;
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        let q = qprincipal(&ai);

        // Job list: envelope/approvals stripped for payload size.
        let (status, body) =
            get(&app, &format!("/api/jobs?tenant_id=t1&principal={q}"), None).await;
        assert_eq!(status, StatusCode::OK);
        let jobs = body.as_array().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0]["id"], job_id);
        assert!(jobs[0].get("envelope").is_none());

        // Detail keeps the record.
        let (status, rec) = get(
            &app,
            &format!("/api/jobs/{job_id}?tenant_id=t1&principal={q}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rec["state"], "awaiting_approval");

        // Other tenant sees nothing.
        let (status, body) =
            get(&app, &format!("/api/jobs?tenant_id=t2&principal={q}"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_array().unwrap().len(), 0);

        // Audit: ai lacks AuditRead -> 403; admin -> events.
        let (status, _) = get(
            &app,
            &format!("/api/audit?tenant_id=t1&principal={q}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let admin = Principal {
            kind: PrincipalKind::Human,
            id: "admin".into(),
        };
        let qa = qprincipal(&admin);
        let (status, events) = get(
            &app,
            &format!("/api/audit?tenant_id=t1&principal={qa}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(events
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["decision"] == "proposed"));

        // Status/policy endpoints.
        let (status, v) = get(
            &app,
            &format!("/api/vuln/status?tenant_id=t1&principal={q}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["loaded"], false);
        let (status, p) = get(
            &app,
            &format!("/api/policy?tenant_id=t1&principal={q}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(p["policy_version"], 7);
        assert_eq!(p["trust_version"], 9);
    }

    /// Serve `body` as JSON on every loopback connection (test upstream).
    fn serve_json(body: &str) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = body.to_string();
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { break };
                let mut buf = [0u8; 8192];
                let _ = std::io::Read::read(&mut sock, &mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
            }
        });
        format!("http://127.0.0.1:{port}/inventory")
    }

    const INVENTORY_JSON: &str = r#"[{"agent_id":"A1","job_id":"j1","action":"inventory","result":{"os":{"pretty_name":"Ubuntu 24.04","kernel":"6.8"},"packages":[{"name":"bash","version":"5.2.15"},{"name":"openssl","version":"3.0.13"}],"listening_ports":[{"port":22,"proto":"tcp"}],"users":[{"name":"root","uid":0}],"services":["ssh","cron"]}}]"#;

    async fn inventory_state() -> ApiState {
        let mut st = ui_state().await;
        st.ingest_inventory = Some(IngestUpstream {
            url: serve_json(INVENTORY_JSON),
            client: Client::new(),
        });
        st
    }

    #[tokio::test]
    async fn inventory_endpoints_proxy_ingest_upstream() {
        let app = router(inventory_state().await);
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        let q = qprincipal(&ai);

        // JSON API passes the snapshot through.
        let (status, body) = get(
            &app,
            &format!("/api/inventory?tenant_id=t1&principal={q}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let snaps = body.as_array().unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0]["agent_id"], "A1");
        assert_eq!(snaps[0]["result"]["packages"][0]["name"], "bash");

        // UI list summarizes per agent.
        let (status, html) =
            get_html(&app, &format!("/ui/inventory?tenant_id=t1&principal={q}")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Ubuntu 24.04"));
        assert!(html.contains("/ui/inventory/A1"));

        // UI detail renders packages/ports/users/services.
        let (status, html) = get_html(
            &app,
            &format!("/ui/inventory/A1?tenant_id=t1&principal={q}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("bash"));
        assert!(html.contains("5.2.15"));
        assert!(html.contains("22/tcp"));
        assert!(html.contains("root"));
        assert!(html.contains("ssh"));

        // Unknown agent -> 404.
        let (status, _) = get_html(
            &app,
            &format!("/ui/inventory/NOPE?tenant_id=t1&principal={q}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn inventory_without_upstream_reports_error() {
        let app = router(ui_state().await);
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        };
        let q = qprincipal(&ai);
        let (status, _) = get(
            &app,
            &format!("/api/inventory?tenant_id=t1&principal={q}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let (status, html) =
            get_html(&app, &format!("/ui/inventory?tenant_id=t1&principal={q}")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("not configured"));
    }
}
